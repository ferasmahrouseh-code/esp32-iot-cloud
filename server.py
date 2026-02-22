"""
═══════════════════════════════════════════════════════════════════════════════
🏭 ESP32 INDUSTRIAL IoT PLATFORM - ENTERPRISE EDITION v6.0.0
═══════════════════════════════════════════════════════════════════════════════
✅ HMAC Signature Verification (Security)
✅ Redis Distributed State
✅ bcrypt Password Hashing
✅ MongoDB Indexes (Auto-create)
✅ Device Secret Rotation API
✅ Telegram Webhook (Not Polling)
✅ Circuit Breaker Pattern
✅ Dead Letter Queue
✅ Soft Delete for Devices
✅ API Versioning (/api/v1/)
✅ Prometheus Metrics
✅ Audit Trail
✅ Fast Mode Support
✅ GPIO Configuration
✅ Multi-tenant Ready
═══════════════════════════════════════════════════════════════════════════════
"""

import os
import asyncio
import logging
import time
import hmac
import hashlib
import secrets
import json
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional, Any, Set
from collections import defaultdict
from contextlib import asynccontextmanager
from enum import Enum
from dataclasses import dataclass, field
import re

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, Depends, BackgroundTasks, Response, Header
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, field_validator, ConfigDict
import bcrypt

# Telegram
import telegram
from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import (
    Application, CommandHandler, CallbackQueryHandler, 
    MessageHandler, ContextTypes, filters
)
from telegram.error import TelegramError, BadRequest, TimedOut, RetryAfter

# Redis (اختياري - يعمل بدونه)
try:
    import redis.asyncio as aioredis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    aioredis = None

# Prometheus Metrics (اختياري)
try:
    from prometheus_client import Counter, Histogram, Gauge, generate_latest, CONTENT_TYPE_LATEST
    PROMETHEUS_AVAILABLE = True
except ImportError:
    PROMETHEUS_AVAILABLE = False

# ═══════════════════════════════════════════════════════════════════════════════
# 🔧 CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

load_dotenv('/home/aboomarhemamy/mysite/.env')

# إنشاء مجلد السجلات
LOG_DIR = os.getenv('LOG_DIR', '/home/aboomarhemamy/mysite/logs')
os.makedirs(LOG_DIR, exist_ok=True)

# ═══════════════════════════════════════════════════════════════════════════════
# 📝 LOGGING CONFIGURATION
# ═══════════════════════════════════════════════════════════════════════════════

class JSONFormatter(logging.Formatter):
    """تنسيق JSON للسجلات"""
    def format(self, record):
        log_data = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for attr in ['device_id', 'user_id', 'request_id', 'chat_id', 'command_id']:
            if hasattr(record, attr):
                log_data[attr] = getattr(record, attr)
        if record.exc_info:
            log_data['exception'] = self.formatException(record.exc_info)
        return json.dumps(log_data, ensure_ascii=False)

class ColoredFormatter(logging.Formatter):
    """تنسيق ملون للكونسول"""
    COLORS = {
        'DEBUG': '33[36m',
        'INFO': '33[32m',
        'WARNING': '33[33m',
        'ERROR': '33[31m',
        'CRITICAL': '33[35m',
    }
    RESET = '33[0m'

    def format(self, record):
        color = self.COLORS.get(record.levelname, '')
        record.levelname = f"{color}{record.levelname}{self.RESET}"
        return super().format(record)

# إعداد السجلات
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("IoT_Platform")
logger.setLevel(logging.INFO)

# File handler (JSON)
file_handler = logging.FileHandler(f'{LOG_DIR}/iot_platform.log', encoding='utf-8')
file_handler.setFormatter(JSONFormatter())
logger.addHandler(file_handler)

# Console handler (Colored)
console_handler = logging.StreamHandler()
console_handler.setFormatter(ColoredFormatter('%(asctime)s - %(name)s - %(levelname)s - %(message)s'))
logger.addHandler(console_handler)

# ═══════════════════════════════════════════════════════════════════════════════
# 🔐 ENVIRONMENT VARIABLES
# ═══════════════════════════════════════════════════════════════════════════════

# Telegram
TELEGRAM_TOKEN = os.getenv('TELEGRAM_TOKEN')
AUTHORIZED_USERS = []
if os.getenv('AUTHORIZED_USERS'):
    AUTHORIZED_USERS = [int(x.strip()) for x in os.getenv('AUTHORIZED_USERS').split(',') if x.strip().isdigit()]
WEBHOOK_URL = os.getenv('WEBHOOK_URL', 'https://aboomarhemamy.pythonanywhere.com/webhook')

# Redis (اختياري)
REDIS_URL = os.getenv('REDIS_URL', 'redis://localhost:6379')
REDIS_ENABLED = os.getenv('REDIS_ENABLED', 'false').lower() == 'true'

# Security
MASTER_SECRET = os.getenv('MASTER_SECRET', secrets.token_hex(32))
HMAC_ENABLED = os.getenv('HMAC_ENABLED', 'true').lower() == 'true'
HMAC_TOLERANCE_SECONDS = int(os.getenv('HMAC_TOLERANCE_SECONDS', '300'))

# Rate Limiting
IP_RATE_LIMIT = int(os.getenv('IP_RATE_LIMIT', '100'))
IP_RATE_WINDOW = int(os.getenv('IP_RATE_WINDOW', '60'))
DEVICE_RATE_LIMIT = float(os.getenv('DEVICE_RATE_LIMIT', '0.5'))

# Timeouts
REQUEST_TIMEOUT = int(os.getenv('REQUEST_TIMEOUT', '10'))
WEBHOOK_TIMEOUT = int(os.getenv('WEBHOOK_TIMEOUT', '5'))
DEVICE_OFFLINE_TIMEOUT = int(os.getenv('DEVICE_OFFLINE_TIMEOUT', '90'))

# Circuit Breaker
CIRCUIT_BREAKER_THRESHOLD = int(os.getenv('CIRCUIT_BREAKER_THRESHOLD', '5'))
CIRCUIT_BREAKER_TIMEOUT = int(os.getenv('CIRCUIT_BREAKER_TIMEOUT', '60'))

# Validation
if not TELEGRAM_TOKEN:
    logger.critical("❌ TELEGRAM_TOKEN مطلوب!")
    raise ValueError("TELEGRAM_TOKEN is required")

if not AUTHORIZED_USERS:
    logger.warning("⚠️ AUTHORIZED_USERS فارغ - البوت لن يستجيب لأي مستخدم")

logger.info(f"✅ Configuration loaded:")
logger.info(f"   📱 Telegram Token: {len(TELEGRAM_TOKEN)} chars")
logger.info(f"   👥 Authorized Users: {len(AUTHORIZED_USERS)}")
logger.info(f"   🔗 Webhook URL: {WEBHOOK_URL}")
logger.info(f"   🔐 HMAC Enabled: {HMAC_ENABLED}")
logger.info(f"   🔴 Redis Enabled: {REDIS_ENABLED}")

# ═══════════════════════════════════════════════════════════════════════════════
# 📊 PROMETHEUS METRICS
# ═══════════════════════════════════════════════════════════════════════════════

if PROMETHEUS_AVAILABLE:
    REQUESTS_TOTAL = Counter('iot_requests_total', 'Total HTTP requests', ['method', 'endpoint', 'status'])
    REQUEST_LATENCY = Histogram('iot_request_latency_seconds', 'Request latency', ['method', 'endpoint'])
    DEVICES_ONLINE = Gauge('iot_devices_online', 'Number of online devices')
    COMMANDS_SENT = Counter('iot_commands_sent_total', 'Commands sent to devices', ['device_id', 'source'])
    FAILED_COMMANDS = Counter('iot_failed_commands_total', 'Failed commands', ['device_id', 'reason'])
    HMAC_FAILURES = Counter('iot_hmac_failures_total', 'HMAC verification failures', ['device_id'])
    TELEGRAM_MESSAGES = Counter('iot_telegram_messages_total', 'Telegram messages', ['type'])

# ═══════════════════════════════════════════════════════════════════════════════
# 📦 ENUMS & MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class ButtonType(str, Enum):
    SWITCH = "switch"
    PUSH = "push"

class CommandType(str, Enum):
    ON = "on"
    OFF = "off"
    PUSH = "push"
    CONFIG = "config"
    RESTART = "restart"

class DeviceStatus(str, Enum):
    ONLINE = "online"
    OFFLINE = "offline"
    UNKNOWN = "unknown"

class CircuitState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"

# ═══════════════════════════════════════════════════════════════════════════════
# 📦 PYDANTIC MODELS
# ═══════════════════════════════════════════════════════════════════════════════

class HeartbeatData(BaseModel):
    """بيانات heartbeat من ESP32 - مع دعم HMAC"""
    model_config = ConfigDict(extra="ignore")
    
    device_id: str = Field(..., min_length=1, max_length=50)
    timestamp: str
    outputs: List[bool] = Field(..., min_length=1, max_length=32)
    ip_address: str
    wifi_strength: int = Field(..., ge=0, le=100)
    uptime: int = Field(..., ge=0)
    free_memory: int = Field(..., ge=0)
    device_name: Optional[str] = None
    firmware_version: Optional[str] = None
    
    # Security fields
    nonce: Optional[str] = Field(None, max_length=64)
    signature: Optional[str] = Field(None, max_length=128)
    
    # GPIO configuration
    output_names: Optional[List[str]] = None
    button_types: Optional[List[str]] = None
    gpio_pins: Optional[List[int]] = None

    @field_validator('device_id')
    @classmethod
    def validate_device_id(cls, v):
        if not re.match(r'^[a-zA-Z0-9_-]+$', v):
            raise ValueError('device_id must be alphanumeric with _ or -')
        return v

class CommandRequest(BaseModel):
    """طلب أمر للجهاز"""
    device_id: str = Field(..., min_length=1, max_length=50)
    command_type: str = Field(..., pattern=r'^(on|off|push)$')
    output_index: int = Field(..., ge=0, le=31)
    idempotency_key: Optional[str] = Field(None, max_length=64)

class DeviceRegister(BaseModel):
    """تسجيل جهاز جديد"""
    device_id: str = Field(..., min_length=1, max_length=50)
    device_name: Optional[str] = Field(None, max_length=100)
    location: Optional[str] = Field(None, max_length=100)
    output_count: int = Field(default=8, ge=1, le=32)

class DeviceSecretRotate(BaseModel):
    """تدوير مفتاح الجهاز"""
    device_id: str = Field(..., min_length=1, max_length=50)
    current_secret: str = Field(..., min_length=32, max_length=64)

class ConfigUpdate(BaseModel):
    """تحديث إعدادات المخرج"""
    output_index: int = Field(..., ge=0, le=31)
    name: Optional[str] = Field(None, max_length=50)
    button_type: Optional[str] = Field(None, pattern=r'^(switch|push)$')
    gpio_pin: Optional[int] = Field(None, ge=0, le=39)

# ═══════════════════════════════════════════════════════════════════════════════
# 🔐 SECURITY UTILITIES
# ═══════════════════════════════════════════════════════════════════════════════

def generate_device_secret() -> str:
    """توليد مفتاح سري للجهاز"""
    return secrets.token_hex(32)

def hash_password(password: str) -> str:
    """تشفير كلمة مرور باستخدام bcrypt"""
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12)).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    """التحقق من كلمة المرور"""
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def compute_hmac(device_secret: str, payload_data: dict) -> str:
    """حساب HMAC للـ payload"""
    # إزالة signature من البيانات قبل الحساب
    data_copy = {k: v for k, v in payload_data.items() if k != 'signature'}
    
    # ترتيب المفاتيح وتحويل إلى JSON
    sorted_data = json.dumps(data_copy, sort_keys=True, separators=(',', ':'))
    
    # حساب HMAC-SHA256
    return hmac.new(
        device_secret.encode('utf-8'),
        sorted_data.encode('utf-8'),
        hashlib.sha256
    ).hexdigest()

def verify_hmac(device_secret: str, payload_data: dict, provided_signature: str) -> bool:
    """التحقق من HMAC signature"""
    expected = compute_hmac(device_secret, payload_data)
    return hmac.compare_digest(expected, provided_signature)

# ═══════════════════════════════════════════════════════════════════════════════
# 🔴 REDIS STATE MANAGER (مع fallback للذاكرة)
# ═══════════════════════════════════════════════════════════════════════════════

class StateManager:
    """مدير الحالة - يدعم Redis أو الذاكرة المحلية"""
    
    def __init__(self):
        self._lock = asyncio.Lock()
        self._local_state: Dict[str, Dict] = {}
        self._redis: Optional[aioredis.Redis] = None
        self._redis_connected = False
        
        # Device index للبحث السريع
        self._device_index: Set[str] = set()
        
        # Nonces للحماية من replay
        self._used_nonces: Dict[str, Set[str]] = defaultdict(set)
        self._nonce_timestamps: Dict[str, Dict[str, float]] = defaultdict(dict)
        
        # Rate limiting
        self._rate_buckets: Dict[str, Dict] = {}
        
        # Idempotency
        self._idempotency_cache: Dict[str, Dict] = {}
    
    async def connect_redis(self):
        """الاتصال بـ Redis"""
        if not REDIS_AVAILABLE or not REDIS_ENABLED:
            logger.info("📦 Using local memory state (Redis disabled)")
            return
        
        try:
            self._redis = aioredis.from_url(REDIS_URL, decode_responses=True)
            await self._redis.ping()
            self._redis_connected = True
            logger.info("✅ Redis connected successfully")
            
            # تحميل device index
            index = await self._redis.smembers("devices:index")
            self._device_index = set(index) if index else set()
            
        except Exception as e:
            logger.warning(f"⚠️ Redis connection failed: {e} - using local memory")
            self._redis_connected = False
    
    async def disconnect_redis(self):
        """قطع الاتصال بـ Redis"""
        if self._redis:
            await self._redis.close()
            self._redis_connected = False
    
    # ═══════════════════════════════════════════════════════════════════════════
    # Device State Operations
    # ═══════════════════════════════════════════════════════════════════════════
    
    async def get_device(self, device_id: str) -> Optional[Dict]:
        """الحصول على بيانات جهاز"""
        async with self._lock:
            if self._redis_connected:
                try:
                    data = await self._redis.hget(f"device:{device_id}", "state")
                    if data:
                        return json.loads(data)
                except Exception as e:
                    logger.warning(f"Redis get error: {e}")
            
            return self._local_state.get(device_id)
    
    async def set_device(self, device_id: str, device_data: Dict):
        """تعيين بيانات جهاز"""
        async with self._lock:
            # تحديث local state
            self._local_state[device_id] = device_data
            self._device_index.add(device_id)
            
            # تحديث Redis
            if self._redis_connected:
                try:
                    await self._redis.hset(f"device:{device_id}", "state", json.dumps(device_data, default=str))
                    await self._redis.sadd("devices:index", device_id)
                except Exception as e:
                    logger.warning(f"Redis set error: {e}")
    
    async def delete_device(self, device_id: str, soft: bool = True):
        """حذف جهاز (soft أو hard)"""
        async with self._lock:
            if soft:
                # Soft delete - وضع علامة محذوف
                if device_id in self._local_state:
                    self._local_state[device_id]['deleted'] = True
                    self._local_state[device_id]['deleted_at'] = datetime.now(timezone.utc).isoformat()
                
                if self._redis_connected:
                    try:
                        data = await self._redis.hget(f"device:{device_id}", "state")
                        if data:
                            device = json.loads(data)
                            device['deleted'] = True
                            device['deleted_at'] = datetime.now(timezone.utc).isoformat()
                            await self._redis.hset(f"device:{device_id}", "state", json.dumps(device))
                    except Exception as e:
                        logger.warning(f"Redis soft delete error: {e}")
            else:
                # Hard delete
                self._local_state.pop(device_id, None)
                self._device_index.discard(device_id)
                
                if self._redis_connected:
                    try:
                        await self._redis.delete(f"device:{device_id}")
                        await self._redis.srem("devices:index", device_id)
                    except Exception as e:
                        logger.warning(f"Redis hard delete error: {e}")
    
    async def get_all_devices(self, include_deleted: bool = False) -> Dict[str, Dict]:
        """الحصول على جميع الأجهزة"""
        async with self._lock:
            devices = {}
            
            if self._redis_connected:
                try:
                    for device_id in self._device_index:
                        data = await self._redis.hget(f"device:{device_id}", "state")
                        if data:
                            device = json.loads(data)
                            if include_deleted or not device.get('deleted', False):
                                devices[device_id] = device
                    return devices
                except Exception as e:
                    logger.warning(f"Redis get_all error: {e}")
            
            # Fallback to local
            for device_id, device in self._local_state.items():
                if include_deleted or not device.get('deleted', False):
                    devices[device_id] = device
            
            return devices
    
    async def get_device_count(self) -> tuple:
        """الحصول على عدد الأجهزة (total, online)"""
        devices = await self.get_all_devices()
        total = len(devices)
        online = sum(1 for d in devices.values() if d.get('online', False))
        
        if PROMETHEUS_AVAILABLE:
            DEVICES_ONLINE.set(online)
        
        return total, online
    
    # ═══════════════════════════════════════════════════════════════════════════
    # Security Operations
    # ═══════════════════════════════════════════════════════════════════════════
    
    async def validate_nonce(self, device_id: str, nonce: str) -> bool:
        """التحقق من nonce (حماية من replay)"""
        if not nonce:
            return True  # Nonce اختياري
        
        async with self._lock:
            if self._redis_connected:
                try:
                    key = f"nonce:{device_id}:{nonce}"
                    if await self._redis.exists(key):
                        return False
                    await self._redis.setex(key, HMAC_TOLERANCE_SECONDS, "1")
                    return True
                except Exception as e:
                    logger.warning(f"Redis nonce error: {e}")
            
            # Fallback to local
            now = time.time()
            
            # تنظيف القديم
            old_nonces = [n for n, t in self._nonce_timestamps[device_id].items() 
                         if now - t > HMAC_TOLERANCE_SECONDS]
            for n in old_nonces:
                self._used_nonces[device_id].discard(n)
                del self._nonce_timestamps[device_id][n]
            
            if nonce in self._used_nonces[device_id]:
                return False
            
            self._used_nonces[device_id].add(nonce)
            self._nonce_timestamps[device_id][nonce] = now
            return True
    
    async def check_rate_limit(self, key: str, max_requests: int, window: int) -> bool:
        """فحص rate limit"""
        async with self._lock:
            if self._redis_connected:
                try:
                    redis_key = f"rate:{key}"
                    count = await self._redis.incr(redis_key)
                    if count == 1:
                        await self._redis.expire(redis_key, window)
                    return count <= max_requests
                except Exception as e:
                    logger.warning(f"Redis rate limit error: {e}")
            
            # Fallback to local
            now = time.time()
            bucket = self._rate_buckets.get(key, {'count': 0, 'window_start': now})
            
            if now - bucket['window_start'] > window:
                bucket = {'count': 0, 'window_start': now}
            
            bucket['count'] += 1
            self._rate_buckets[key] = bucket
            
            return bucket['count'] <= max_requests
    
    async def check_idempotency(self, key: str) -> Optional[Dict]:
        """فحص idempotency"""
        async with self._lock:
            if self._redis_connected:
                try:
                    data = await self._redis.get(f"idempotency:{key}")
                    if data:
                        return json.loads(data)
                except Exception as e:
                    logger.warning(f"Redis idempotency error: {e}")
            
            return self._idempotency_cache.get(key)
    
    async def set_idempotency(self, key: str, result: Dict, ttl: int = 3600):
        """تعيين نتيجة idempotency"""
        async with self._lock:
            self._idempotency_cache[key] = result
            
            if self._redis_connected:
                try:
                    await self._redis.setex(f"idempotency:{key}", ttl, json.dumps(result))
                except Exception as e:
                    logger.warning(f"Redis idempotency set error: {e}")

# إنشاء مدير الحالة
state_manager = StateManager()

# ═══════════════════════════════════════════════════════════════════════════════
# ⚡ CIRCUIT BREAKER
# ═══════════════════════════════════════════════════════════════════════════════

@dataclass
class CircuitBreaker:
    """Circuit Breaker للحماية من الفشل المتكرر"""
    name: str
    threshold: int = CIRCUIT_BREAKER_THRESHOLD
    timeout: int = CIRCUIT_BREAKER_TIMEOUT
    
    failure_count: int = 0
    last_failure_time: Optional[float] = None
    state: CircuitState = CircuitState.CLOSED
    
    def record_success(self):
        """تسجيل نجاح"""
        self.failure_count = 0
        self.state = CircuitState.CLOSED
    
    def record_failure(self):
        """تسجيل فشل"""
        self.failure_count += 1
        self.last_failure_time = time.time()
        
        if self.failure_count >= self.threshold:
            self.state = CircuitState.OPEN
            logger.warning(f"⚡ Circuit breaker '{self.name}' OPENED after {self.failure_count} failures")
    
    def can_execute(self) -> bool:
        """هل يمكن التنفيذ؟"""
        if self.state == CircuitState.CLOSED:
            return True
        
        if self.state == CircuitState.OPEN:
            if time.time() - self.last_failure_time > self.timeout:
                self.state = CircuitState.HALF_OPEN
                logger.info(f"⚡ Circuit breaker '{self.name}' HALF_OPEN - testing")
                return True
            return False
        
        # HALF_OPEN
        return True

# Circuit breakers للخدمات
telegram_circuit = CircuitBreaker("telegram")

# ═══════════════════════════════════════════════════════════════════════════════
# 📋 DEAD LETTER QUEUE
# ═══════════════════════════════════════════════════════════════════════════════

class DeadLetterQueue:
    """قائمة الأوامر الفاشلة"""
    
    def __init__(self):
        self._queue: List[Dict] = []
        self._lock = asyncio.Lock()
    
    async def add(self, device_id: str, command: Dict, error: str):
        """إضافة أمر فاشل"""
        async with self._lock:
            entry = {
                "device_id": device_id,
                "command": command,
                "error": error,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "retry_count": 0,
                "status": "pending"
            }
            self._queue.append(entry)
            
            if PROMETHEUS_AVAILABLE:
                FAILED_COMMANDS.labels(device_id=device_id, reason=error[:50]).inc()
            
            logger.warning(f"📋 Command added to DLQ for {device_id}: {error}")
    
    async def get_pending(self, limit: int = 100) -> List[Dict]:
        """الحصول على الأوامر المعلقة"""
        async with self._lock:
            return [e for e in self._queue if e['status'] == 'pending'][:limit]
    
    async def mark_processed(self, index: int, success: bool):
        """تحديث حالة أمر"""
        async with self._lock:
            if 0 <= index < len(self._queue):
                self._queue[index]['status'] = 'processed' if success else 'failed'
                self._queue[index]['processed_at'] = datetime.now(timezone.utc).isoformat()
    
    async def retry_pending(self, max_retries: int = 3):
        """إعادة محاولة الأوامر الفاشلة"""
        async with self._lock:
            for entry in self._queue:
                if entry['status'] == 'pending' and entry['retry_count'] < max_retries:
                    device = await state_manager.get_device(entry['device_id'])
                    if device and device.get('online', False):
                        # إعادة إضافة الأمر
                        device.setdefault('pending_commands', []).append(entry['command'])
                        entry['retry_count'] += 1
                        entry['last_retry'] = datetime.now(timezone.utc).isoformat()
                        logger.info(f"🔄 Retrying command for {entry['device_id']} (attempt {entry['retry_count']})")

dlq = DeadLetterQueue()

# ═══════════════════════════════════════════════════════════════════════════════
# 📜 AUDIT TRAIL
# ═══════════════════════════════════════════════════════════════════════════════

class AuditTrail:
    """سجل التدقيق"""
    
    def __init__(self):
        self._log: List[Dict] = []
        self._lock = asyncio.Lock()
        self._max_entries = 10000
    
    async def log(self, action: str, resource: str, details: Dict, 
                  user_id: Optional[int] = None, device_id: Optional[str] = None,
                  ip_address: Optional[str] = None):
        """تسجيل حدث"""
        async with self._lock:
            entry = {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "action": action,
                "resource": resource,
                "details": details,
                "user_id": user_id,
                "device_id": device_id,
                "ip_address": ip_address
            }
            self._log.append(entry)
            
            # تنظيف القديم
            if len(self._log) > self._max_entries:
                self._log = self._log[-self._max_entries:]
    
    async def get_recent(self, limit: int = 100, action: Optional[str] = None) -> List[Dict]:
        """الحصول على السجلات الأخيرة"""
        async with self._lock:
            logs = self._log
            if action:
                logs = [e for e in logs if e['action'] == action]
            return logs[-limit:]

audit = AuditTrail()

# ═══════════════════════════════════════════════════════════════════════════════
# 📱 DEVICE CONFIGURATION LOADER
# ═══════════════════════════════════════════════════════════════════════════════

async def load_device_configs():
    """تحميل إعدادات الأجهزة من البيئة"""
    device_count = int(os.getenv('DEVICE_COUNT', '1'))
    logger.info(f"📱 Loading {device_count} device(s) configuration...")
    
    for i in range(1, device_count + 1):
        device_id = os.getenv(f'DEVICE_{i}_ID', f'esp32_{i}')
        device_name = os.getenv(f'DEVICE_{i}_NAME', f'ESP32 رقم {i}')
        device_url = os.getenv(f'DEVICE_{i}_URL', f'http://192.168.1.{100 + i}')
        device_location = os.getenv(f'DEVICE_{i}_LOCATION', f'موقع {i}')
        device_secret = os.getenv(f'DEVICE_{i}_SECRET', generate_device_secret())
        
        # تحميل إعدادات المخارج
        output_names = []
        button_types = []
        gpio_pins = []
        default_gpios = [4, 13, 14, 18, 19, 23, 25, 26]
        
        for j in range(1, 9):
            output_name = os.getenv(f'DEVICE_{i}_OUTPUT_{j}_NAME', f'مخرج {j}')
            button_type = os.getenv(f'DEVICE_{i}_OUTPUT_{j}_TYPE', 'switch').lower()
            gpio_pin = int(os.getenv(f'DEVICE_{i}_OUTPUT_{j}_GPIO', str(default_gpios[j-1] if j <= 8 else 0)))
            output_names.append(output_name)
            button_types.append(button_type)
            gpio_pins.append(gpio_pin)
        
        device_config = {
            'id': device_id,
            'name': device_name,
            'url': device_url,
            'location': device_location,
            'device_secret': device_secret,
            'outputs': [False] * 8,
            'output_names': output_names,
            'button_types': button_types,
            'gpio_pins': gpio_pins,
            'online': False,
            'last_heartbeat': None,
            'last_update': datetime.now(timezone.utc).isoformat(),
            'pending_commands': [],
            'fast_mode': False,
            'fast_mode_until': None,
            'error_count': 0,
            'response_time': 0.0,
            'firmware_version': None,
            'wifi_strength': 0,
            'free_memory': 0,
            'uptime': 0,
            'ip_address': None,
            'deleted': False
        }
        
        await state_manager.set_device(device_id, device_config)
        logger.info(f"   ✅ Device loaded: {device_name} ({device_id})")
    
    total, online = await state_manager.get_device_count()
    logger.info(f"📱 Total devices loaded: {total}")

# ═══════════════════════════════════════════════════════════════════════════════
# 🤖 TELEGRAM BOT MANAGER
# ═══════════════════════════════════════════════════════════════════════════════

class TelegramBotManager:
    """مدير بوت التليجرام"""
    
    def __init__(self):
        self.application = None
        self.initialized = False
        self.webhook_set = False
        self._init_lock = asyncio.Lock()
        self.status = "stopped"
        self.last_error = None
    
    async def initialize(self) -> bool:
        """تهيئة البوت"""
        async with self._init_lock:
            if self.initialized:
                return True
            
            try:
                logger.info("🤖 Initializing Telegram bot...")
                
                builder = Application.builder()
                builder.token(TELEGRAM_TOKEN)
                builder.connect_timeout(REQUEST_TIMEOUT)
                builder.read_timeout(REQUEST_TIMEOUT)
                builder.write_timeout(REQUEST_TIMEOUT)
                builder.pool_timeout(REQUEST_TIMEOUT)
                builder.concurrent_updates(True)
                
                self.application = builder.build()
                await self._add_handlers()
                await self.application.initialize()
                
                self.initialized = True
                self.status = "initialized"
                logger.info("✅ Telegram bot initialized")
                return True
                
            except Exception as e:
                logger.error(f"❌ Bot initialization failed: {e}")
                self.last_error = str(e)
                self.status = "error"
                return False
    
    async def _add_handlers(self):
        """إضافة معالجات الأوامر"""
        handlers = [
            CommandHandler("start", self._cmd_start),
            CommandHandler("status", self._cmd_status),
            CommandHandler("devices", self._cmd_devices),
            CommandHandler("control", self._cmd_control),
            CommandHandler("help", self._cmd_help),
            CommandHandler("config", self._cmd_config),
            CommandHandler("cancel", self._cmd_cancel),
            CommandHandler("audit", self._cmd_audit),
            CommandHandler("security", self._cmd_security),
            CallbackQueryHandler(self._callback_device, pattern="^device:"),
            CallbackQueryHandler(self._callback_toggle, pattern="^toggle:"),
            CallbackQueryHandler(self._callback_push, pattern="^push:"),
            CallbackQueryHandler(self._callback_refresh, pattern="^refresh:"),
            CallbackQueryHandler(self._callback_back, pattern="^back_to_main$"),
            CallbackQueryHandler(self._callback_config_device, pattern="^cfg_device:"),
            CallbackQueryHandler(self._callback_edit_output, pattern="^edit_out:"),
            CallbackQueryHandler(self._callback_change_type, pattern="^chg_type:"),
            CallbackQueryHandler(self._callback_restart, pattern="^restart:"),
            CallbackQueryHandler(self._callback_confirm_restart, pattern="^confirm_restart:"),
            CallbackQueryHandler(self._callback_back_config, pattern="^back_to_config:"),
            CallbackQueryHandler(self._callback_rename_output, pattern="^rename_out:"),
            CallbackQueryHandler(self._callback_change_gpio, pattern="^chg_gpio:"),
            CallbackQueryHandler(self._callback_rename_device, pattern="^rename_dev:"),
            CallbackQueryHandler(self._callback_set_gpio, pattern="^set_gpio:"),
            CallbackQueryHandler(self._callback_rotate_secret, pattern="^rotate_secret:"),
            MessageHandler(filters.TEXT & ~filters.COMMAND, self._handle_text),
        ]
        
        for handler in handlers:
            self.application.add_handler(handler)
    
    async def setup_webhook(self) -> bool:
        """إعداد Webhook"""
        try:
            if not self.initialized:
                await self.initialize()
            
            if not self.application:
                return False
            
            await self.application.bot.delete_webhook()
            await asyncio.sleep(0.5)
            
            result = await self.application.bot.set_webhook(
                url=WEBHOOK_URL,
                max_connections=40,
                allowed_updates=["message", "callback_query"]
            )
            
            if result:
                self.webhook_set = True
                self.status = "running"
                logger.info(f"✅ Webhook configured: {WEBHOOK_URL}")
                return True
                
        except Exception as e:
            logger.error(f"❌ Webhook setup failed: {e}")
            self.last_error = str(e)
        
        return False
    
    async def remove_webhook(self) -> bool:
        """إزالة Webhook"""
        try:
            if self.application:
                await self.application.bot.delete_webhook()
                self.webhook_set = False
                self.status = "stopped"
                logger.info("✅ Webhook removed")
                return True
        except Exception as e:
            logger.error(f"❌ Webhook removal failed: {e}")
        return False
    
    async def process_update(self, update_data: dict) -> bool:
        """معالجة تحديث"""
        if not telegram_circuit.can_execute():
            logger.warning("⚡ Telegram circuit breaker is OPEN - skipping update")
            return False
        
        try:
            if not self.initialized:
                await self.initialize()
            
            if not self.application:
                return False
            
            update = Update.de_json(update_data, self.application.bot)
            if not update:
                return False
            
            await asyncio.wait_for(
                self.application.process_update(update),
                timeout=WEBHOOK_TIMEOUT
            )
            
            telegram_circuit.record_success()
            return True
            
        except asyncio.TimeoutError:
            logger.warning(f"⏱️ Update processing timed out")
            telegram_circuit.record_failure()
            return False
        except Exception as e:
            logger.error(f"❌ Error processing update: {e}")
            telegram_circuit.record_failure()
            return False
    
    def _is_authorized(self, user_id: int) -> bool:
        """التحقق من صلاحية المستخدم"""
        return user_id in AUTHORIZED_USERS
    
    # ═══════════════════════════════════════════════════════════════════════════
    # 📝 BOT COMMANDS
    # ═══════════════════════════════════════════════════════════════════════════
    
    async def _cmd_start(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر البدء"""
        try:
            user_id = update.effective_user.id
            
            if PROMETHEUS_AVAILABLE:
                TELEGRAM_MESSAGES.labels(type="command").inc()
            
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح لك باستخدام هذا البوت")
                await audit.log("unauthorized_access", "telegram", {"user_id": user_id})
                return
            
            total, online = await state_manager.get_device_count()
            
            welcome = (
                "🏭 *مرحباً بك في منصة IoT الصناعية v6.0*\n\n"
                f"📊 *حالة النظام:* {online}/{total} جهاز متصل\n\n"
                "*📋 الأوامر:*\n"
                "📱 /devices - عرض الأجهزة\n"
                "🕹️ /control - لوحة التحكم\n"
                "📊 /status - حالة النظام\n"
                "⚙️ /config - إعدادات GPIO\n"
                "🔐 /security - إعدادات الأمان\n"
                "📜 /audit - سجل التدقيق\n"
                "❓ /help - المساعدة\n\n"
                "*✨ الميزات الجديدة:*\n"
                "🔐 HMAC Signature Verification\n"
                "⚡ Circuit Breaker Protection\n"
                "📋 Dead Letter Queue\n"
                "📜 Audit Trail"
            )
            
            await update.message.reply_text(welcome, parse_mode='Markdown')
            await audit.log("bot_start", "telegram", {"user_id": user_id}, user_id=user_id)
            
        except Exception as e:
            logger.error(f"❌ Error in start command: {e}")
    
    async def _cmd_status(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر الحالة"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            total, online = await state_manager.get_device_count()
            devices = await state_manager.get_all_devices()
            
            # حساب الإحصائيات
            total_outputs_on = 0
            total_switch = 0
            total_push = 0
            
            for device in devices.values():
                button_types = device.get('button_types', ['switch'] * 8)
                outputs = device.get('outputs', [False] * 8)
                
                for i, (state, btype) in enumerate(zip(outputs, button_types)):
                    if btype == 'switch':
                        total_switch += 1
                        if state:
                            total_outputs_on += 1
                    else:
                        total_push += 1
            
            status_text = (
                "📊 *حالة النظام الشاملة*\n\n"
                f"🏭 *الإصدار:* v6.0.0 Enterprise\n"
                f"📱 *الأجهزة:* {online}/{total} متصل\n"
                f"⚡ *المخارج النشطة:* {total_outputs_on}/{total_switch}\n"
                f"🔀 *أزرار تبديل:* {total_switch}\n"
                f"👆 *أزرار ضغط:* {total_push}\n\n"
                f"*🔐 الأمان:*\n"
                f"   • HMAC: {'✅ مفعل' if HMAC_ENABLED else '❌ معطل'}\n"
                f"   • Redis: {'✅ متصل' if state_manager._redis_connected else '📦 محلي'}\n"
                f"   • Circuit: {telegram_circuit.state.value}\n\n"
            )
            
            # تفاصيل كل جهاز
            for device_id, device in devices.items():
                emoji = "🟢" if device.get('online') else "🔴"
                name = device.get('name', device_id)
                
                button_types = device.get('button_types', ['switch'] * 8)
                outputs = device.get('outputs', [False] * 8)
                active = sum(1 for i, s in enumerate(outputs) if s and button_types[i] == 'switch')
                switches = sum(1 for t in button_types if t == 'switch')
                
                status_text += f"{emoji} *{name}*: {active}/{switches} نشط\n"
            
            await update.message.reply_text(status_text, parse_mode='Markdown')
            
        except Exception as e:
            logger.error(f"❌ Error in status command: {e}")
    
    async def _cmd_devices(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر عرض الأجهزة"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            devices = await state_manager.get_all_devices()
            
            if not devices:
                await update.message.reply_text("❌ لا توجد أجهزة مسجلة")
                return
            
            text = "📱 *الأجهزة المسجلة:*\n\n"
            
            for device_id, device in devices.items():
                emoji = "🟢" if device.get('online') else "🔴"
                name = device.get('name', device_id)
                location = device.get('location', 'غير محدد')
                
                text += f"{emoji} *{name}*\n"
                text += f"   🆔 `{device_id}`\n"
                text += f"   📍 {location}\n"
                
                if device.get('online'):
                    wifi = device.get('wifi_strength', 0)
                    memory = device.get('free_memory', 0)
                    uptime = device.get('uptime', 0)
                    text += f"   📶 WiFi: {wifi}%\n"
                    text += f"   💾 Memory: {memory} KB\n"
                    text += f"   ⏱️ Uptime: {uptime // 60}m\n"
                
                text += "\n"
            
            await update.message.reply_text(text, parse_mode='Markdown')
            
        except Exception as e:
            logger.error(f"❌ Error in devices command: {e}")
    
    async def _cmd_control(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر التحكم"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            devices = await state_manager.get_all_devices()
            
            if not devices:
                await update.message.reply_text("❌ لا توجد أجهزة")
                return
            
            keyboard = []
            for device_id, device in devices.items():
                emoji = "🟢" if device.get('online') else "🔴"
                name = device.get('name', device_id)
                keyboard.append([InlineKeyboardButton(
                    f"{emoji} {name}",
                    callback_data=f"device:{device_id}"
                )])
            
            await update.message.reply_text(
                "🕹️ *لوحة التحكم*\n\nاختر الجهاز:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in control command: {e}")
    
    async def _cmd_config(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر الإعدادات"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            devices = await state_manager.get_all_devices()
            
            if not devices:
                await update.message.reply_text("❌ لا توجد أجهزة")
                return
            
            keyboard = []
            for device_id, device in devices.items():
                emoji = "🟢" if device.get('online') else "🔴"
                name = device.get('name', device_id)
                keyboard.append([InlineKeyboardButton(
                    f"⚙️ {emoji} {name}",
                    callback_data=f"cfg_device:{device_id}"
                )])
            
            await update.message.reply_text(
                "⚙️ *إعدادات الأجهزة*\n\nاختر الجهاز:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in config command: {e}")
    
    async def _cmd_help(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر المساعدة"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            help_text = (
                "📖 *دليل المنصة v6.0*\n\n"
                "*الأوامر الأساسية:*\n"
                "▶️ /start - بدء البوت\n"
                "🕹️ /control - التحكم\n"
                "📱 /devices - الأجهزة\n"
                "📊 /status - الحالة\n"
                "⚙️ /config - الإعدادات\n"
                "❌ /cancel - إلغاء\n\n"
                "*أوامر الأمان:*\n"
                "🔐 /security - إعدادات الأمان\n"
                "📜 /audit - سجل التدقيق\n\n"
                "*أنواع الأزرار:*\n"
                "🔀 *تبديل:* يحافظ على حالته\n"
                "👆 *ضغط:* يعمل لحظياً\n\n"
                "*ميزات الأمان:*\n"
                "🔐 HMAC Signature\n"
                "⚡ Circuit Breaker\n"
                "📋 Dead Letter Queue\n"
                "📜 Audit Trail\n"
                "🔴 Redis Distributed State"
            )
            
            await update.message.reply_text(help_text, parse_mode='Markdown')
            
        except Exception as e:
            logger.error(f"❌ Error in help command: {e}")
    
    async def _cmd_cancel(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر الإلغاء"""
        context.user_data.pop('awaiting_rename', None)
        await update.message.reply_text("❌ تم الإلغاء\n\n/control للتحكم")
    
    async def _cmd_audit(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر سجل التدقيق"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            logs = await audit.get_recent(20)
            
            if not logs:
                await update.message.reply_text("📜 لا توجد سجلات")
                return
            
            text = "📜 *سجل التدقيق (آخر 20):*\n\n"
            
            for log in logs[-10:]:  # آخر 10 فقط للعرض
                ts = log['timestamp'][:19].replace('T', ' ')
                action = log['action']
                resource = log['resource']
                text += f"`{ts}`\n   {action} → {resource}\n\n"
            
            await update.message.reply_text(text, parse_mode='Markdown')
            
        except Exception as e:
            logger.error(f"❌ Error in audit command: {e}")
    
    async def _cmd_security(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """أمر إعدادات الأمان"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                await update.message.reply_text("❌ غير مصرح")
                return
            
            devices = await state_manager.get_all_devices()
            
            text = (
                "🔐 *إعدادات الأمان*\n\n"
                f"*الحالة العامة:*\n"
                f"   • HMAC: {'✅ مفعل' if HMAC_ENABLED else '❌ معطل'}\n"
                f"   • Redis: {'✅ متصل' if state_manager._redis_connected else '📦 محلي'}\n"
                f"   • Tolerance: {HMAC_TOLERANCE_SECONDS}s\n\n"
                f"*Circuit Breaker:*\n"
                f"   • State: {telegram_circuit.state.value}\n"
                f"   • Failures: {telegram_circuit.failure_count}/{telegram_circuit.threshold}\n\n"
                f"*مفاتيح الأجهزة:*\n"
            )
            
            keyboard = []
            for device_id, device in devices.items():
                name = device.get('name', device_id)
                secret = device.get('device_secret', 'N/A')
                text += f"   • {name}: `{secret[:8]}...`\n"
                
                keyboard.append([InlineKeyboardButton(
                    f"🔄 تدوير مفتاح {name}",
                    callback_data=f"rotate_secret:{device_id}"
                )])
            
            keyboard.append([InlineKeyboardButton("🔙 رجوع", callback_data="back_to_main")])
            
            await update.message.reply_text(
                text,
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in security command: {e}")
    
    # ═══════════════════════════════════════════════════════════════════════════
    # 🔘 CALLBACK HANDLERS
    # ═══════════════════════════════════════════════════════════════════════════
    
    async def _callback_device(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback اختيار جهاز"""
        query = update.callback_query
        
        try:
            await query.answer()
            device_id = query.data.split(":")[1]
            await self._update_control_ui(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in device callback: {e}")
    
    async def _callback_toggle(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تبديل مخرج"""
        query = update.callback_query
        
        try:
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            if not device.get('online'):
                await query.answer("⚠️ الجهاز غير متصل", show_alert=True)
                return
            
            # تبديل الحالة
            outputs = device.get('outputs', [False] * 8)
            new_state = not outputs[output_index]
            command_type = "on" if new_state else "off"
            output_name = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])[output_index]
            
            # تحديث الحالة
            outputs[output_index] = new_state
            device['outputs'] = outputs
            device['last_update'] = datetime.now(timezone.utc).isoformat()
            
            # إضافة الأمر
            command = {
                "type": command_type,
                "index": output_index,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            # تفعيل Fast Mode
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            # تسجيل
            if PROMETHEUS_AVAILABLE:
                COMMANDS_SENT.labels(device_id=device_id, source="telegram").inc()
            
            await audit.log(
                "output_toggle", "device",
                {"output_index": output_index, "new_state": new_state},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            logger.info(f"⚡ Toggle: {device_id} output {output_index} -> {command_type}")
            
            await query.answer(f"{'🟢 تشغيل' if new_state else '🔴 إيقاف'} {output_name}")
            await self._update_control_ui(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in toggle callback: {e}")
            await query.answer("❌ حدث خطأ", show_alert=True)
    
    async def _callback_push(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback ضغط مخرج"""
        query = update.callback_query
        
        try:
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            if not device.get('online'):
                await query.answer("⚠️ الجهاز غير متصل", show_alert=True)
                return
            
            output_name = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])[output_index]
            
            # إضافة أمر الضغط
            command = {
                "type": "push",
                "index": output_index,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            # تفعيل Fast Mode
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=15)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            if PROMETHEUS_AVAILABLE:
                COMMANDS_SENT.labels(device_id=device_id, source="telegram").inc()
            
            await audit.log(
                "output_push", "device",
                {"output_index": output_index},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            logger.info(f"👆 Push: {device_id} output {output_index}")
            await query.answer(f"👆 ضغط {output_name}")
            
        except Exception as e:
            logger.error(f"❌ Error in push callback: {e}")
            await query.answer("❌ حدث خطأ", show_alert=True)
    
    async def _callback_refresh(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تحديث"""
        query = update.callback_query
        
        try:
            await query.answer("🔄 جاري التحديث...")
            device_id = query.data.split(":")[1]
            await self._update_control_ui(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in refresh callback: {e}")
    
    async def _callback_back(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback الرجوع"""
        query = update.callback_query
        
        try:
            await query.answer()
            
            devices = await state_manager.get_all_devices()
            
            keyboard = []
            for device_id, device in devices.items():
                emoji = "🟢" if device.get('online') else "🔴"
                name = device.get('name', device_id)
                keyboard.append([InlineKeyboardButton(
                    f"{emoji} {name}",
                    callback_data=f"device:{device_id}"
                )])
            
            await query.edit_message_text(
                "🕹️ *لوحة التحكم*\n\nاختر الجهاز:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in back callback: {e}")
    
    async def _callback_config_device(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback إعدادات جهاز"""
        query = update.callback_query
        
        try:
            await query.answer()
            device_id = query.data.split(":")[1]
            await self._show_config_menu(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in config device callback: {e}")
    
    async def _callback_edit_output(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تعديل مخرج"""
        query = update.callback_query
        
        try:
            await query.answer()
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            output_names = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])
            button_types = device.get('button_types', ['switch'] * 8)
            gpio_pins = device.get('gpio_pins', [4, 13, 14, 18, 19, 23, 25, 26])
            
            current_name = output_names[output_index] if output_index < len(output_names) else f'مخرج {output_index+1}'
            current_type = button_types[output_index] if output_index < len(button_types) else 'switch'
            current_gpio = gpio_pins[output_index] if output_index < len(gpio_pins) else 0
            
            type_emoji = "👆" if current_type == 'push' else "🔀"
            type_text = "ضغط" if current_type == 'push' else "تبديل"
            new_type = "تبديل" if current_type == 'push' else "ضغط"
            
            text = (
                f"✏️ *تعديل المخرج {output_index + 1}*\n\n"
                f"📛 الاسم: `{current_name}`\n"
                f"📍 GPIO: `{current_gpio}`\n"
                f"🔘 النوع: {type_emoji} {type_text}\n"
            )
            
            keyboard = [
                [InlineKeyboardButton("✏️ تغيير الاسم", callback_data=f"rename_out:{device_id}:{output_index}")],
                [InlineKeyboardButton(f"📍 تغيير GPIO ({current_gpio})", callback_data=f"chg_gpio:{device_id}:{output_index}")],
                [InlineKeyboardButton(f"🔀 تغيير النوع إلى {new_type}", callback_data=f"chg_type:{device_id}:{output_index}")],
                [InlineKeyboardButton("🔙 رجوع", callback_data=f"back_to_config:{device_id}")]
            ]
            
            await query.edit_message_text(
                text,
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in edit output callback: {e}")
    
    async def _callback_change_type(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تغيير نوع المخرج"""
        query = update.callback_query
        
        try:
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            button_types = device.get('button_types', ['switch'] * 8)
            old_type = button_types[output_index] if output_index < len(button_types) else 'switch'
            new_type = 'switch' if old_type == 'push' else 'push'
            
            # تحديث النوع
            while len(button_types) <= output_index:
                button_types.append('switch')
            button_types[output_index] = new_type
            device['button_types'] = button_types
            
            # إذا تحول لـ push، اجعل الحالة OFF
            if new_type == 'push':
                outputs = device.get('outputs', [False] * 8)
                if output_index < len(outputs):
                    outputs[output_index] = False
                    device['outputs'] = outputs
            
            # إضافة أمر التكوين
            command = {
                "type": "config",
                "action": "change_type",
                "index": output_index,
                "new_type": new_type,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            # تفعيل Fast Mode
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=20)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            await audit.log(
                "output_type_change", "device",
                {"output_index": output_index, "old_type": old_type, "new_type": new_type},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            new_type_text = "ضغط" if new_type == 'push' else "تبديل"
            await query.answer(f"✅ تم التغيير إلى {new_type_text}")
            
            await self._show_config_menu(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in change type callback: {e}")
            await query.answer("❌ حدث خطأ", show_alert=True)
    
    async def _callback_restart(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback إعادة تشغيل"""
        query = update.callback_query
        
        try:
            await query.answer()
            device_id = query.data.split(":")[1]
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            if not device.get('online'):
                await query.answer("⚠️ الجهاز غير متصل", show_alert=True)
                return
            
            name = device.get('name', device_id)
            
            keyboard = [
                [
                    InlineKeyboardButton("✅ نعم", callback_data=f"confirm_restart:{device_id}"),
                    InlineKeyboardButton("❌ إلغاء", callback_data=f"back_to_config:{device_id}")
                ]
            ]
            
            await query.edit_message_text(
                f"⚠️ *تأكيد إعادة التشغيل*\n\n"
                f"📱 *{name}*\n\n"
                f"⏱️ سيستغرق 10-30 ثانية",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in restart callback: {e}")
    
    async def _callback_confirm_restart(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تأكيد إعادة التشغيل"""
        query = update.callback_query
        
        try:
            device_id = query.data.split(":")[1]
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            if not device.get('online'):
                await query.answer("⚠️ الجهاز غير متصل", show_alert=True)
                return
            
            # إضافة أمر إعادة التشغيل
            command = {
                "type": "restart",
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            # تفعيل Fast Mode
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=10)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            await audit.log(
                "device_restart", "device",
                {},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            name = device.get('name', device_id)
            logger.info(f"🔄 Restart: {device_id}")
            
            await query.answer("🔄 جاري إعادة التشغيل...")
            await query.edit_message_text(
                f"🔄 *جاري إعادة التشغيل*\n\n"
                f"📱 {name}\n\n"
                f"⏱️ انتظر 10-30 ثانية...",
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in confirm restart callback: {e}")
    
    async def _callback_back_config(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback الرجوع للإعدادات"""
        query = update.callback_query
        
        try:
            await query.answer()
            device_id = query.data.split(":")[1]
            await self._show_config_menu(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in back config callback: {e}")
    
    async def _callback_rename_output(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تغيير اسم مخرج"""
        query = update.callback_query
        
        try:
            await query.answer()
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            output_names = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])
            current_name = output_names[output_index] if output_index < len(output_names) else f'مخرج {output_index+1}'
            
            context.user_data['awaiting_rename'] = {
                'device_id': device_id,
                'output_index': output_index,
                'type': 'output'
            }
            
            keyboard = [[InlineKeyboardButton("❌ إلغاء", callback_data=f"edit_out:{device_id}:{output_index}")]]
            
            await query.edit_message_text(
                f"✏️ *تغيير اسم المخرج {output_index + 1}*\n\n"
                f"الاسم الحالي: `{current_name}`\n\n"
                "📝 أرسل الاسم الجديد:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in rename output callback: {e}")
    
    async def _callback_change_gpio(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تغيير GPIO"""
        query = update.callback_query
        
        try:
            await query.answer()
            _, device_id, output_index = query.data.split(":")
            output_index = int(output_index)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            gpio_pins = device.get('gpio_pins', [4, 13, 14, 18, 19, 23, 25, 26])
            current_gpio = gpio_pins[output_index] if output_index < len(gpio_pins) else 0
            
            available_gpios = [4, 5, 12, 13, 14, 15, 16, 17, 18, 19, 21, 22, 23, 25, 26, 27, 32, 33]
            
            keyboard = []
            row = []
            for gpio in available_gpios:
                marker = "✅" if gpio == current_gpio else ""
                row.append(InlineKeyboardButton(
                    f"{marker}{gpio}",
                    callback_data=f"set_gpio:{device_id}:{output_index}:{gpio}"
                ))
                if len(row) == 4:
                    keyboard.append(row)
                    row = []
            if row:
                keyboard.append(row)
            
            keyboard.append([InlineKeyboardButton("🔙 رجوع", callback_data=f"edit_out:{device_id}:{output_index}")])
            
            await query.edit_message_text(
                f"📍 *تغيير GPIO للمخرج {output_index + 1}*\n\n"
                f"GPIO الحالي: `{current_gpio}`\n\n"
                "اختر GPIO جديد:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in change gpio callback: {e}")
    
    async def _callback_set_gpio(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تعيين GPIO"""
        query = update.callback_query
        
        try:
            _, device_id, output_index, new_gpio = query.data.split(":")
            output_index = int(output_index)
            new_gpio = int(new_gpio)
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            gpio_pins = device.get('gpio_pins', [4, 13, 14, 18, 19, 23, 25, 26])
            old_gpio = gpio_pins[output_index] if output_index < len(gpio_pins) else 0
            
            # تحديث GPIO
            while len(gpio_pins) <= output_index:
                gpio_pins.append(0)
            gpio_pins[output_index] = new_gpio
            device['gpio_pins'] = gpio_pins
            
            # إضافة أمر التكوين
            command = {
                "type": "config",
                "action": "change_gpio",
                "index": output_index,
                "old_gpio": old_gpio,
                "new_gpio": new_gpio,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=20)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            await audit.log(
                "gpio_change", "device",
                {"output_index": output_index, "old_gpio": old_gpio, "new_gpio": new_gpio},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            await query.answer(f"✅ تم تغيير GPIO إلى {new_gpio}")
            await self._show_config_menu(query, device_id)
            
        except Exception as e:
            logger.error(f"❌ Error in set gpio callback: {e}")
            await query.answer("❌ حدث خطأ", show_alert=True)
    
    async def _callback_rename_device(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تغيير اسم الجهاز"""
        query = update.callback_query
        
        try:
            await query.answer()
            device_id = query.data.split(":")[1]
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            current_name = device.get('name', device_id)
            
            context.user_data['awaiting_rename'] = {
                'device_id': device_id,
                'type': 'device'
            }
            
            keyboard = [[InlineKeyboardButton("❌ إلغاء", callback_data=f"back_to_config:{device_id}")]]
            
            await query.edit_message_text(
                f"✏️ *تغيير اسم الجهاز*\n\n"
                f"🆔 `{device_id}`\n"
                f"الاسم الحالي: `{current_name}`\n\n"
                "📝 أرسل الاسم الجديد:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in rename device callback: {e}")
    
    async def _callback_rotate_secret(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """callback تدوير مفتاح الجهاز"""
        query = update.callback_query
        
        try:
            device_id = query.data.split(":")[1]
            
            device = await state_manager.get_device(device_id)
            if not device:
                await query.answer("❌ الجهاز غير موجود", show_alert=True)
                return
            
            # توليد مفتاح جديد
            old_secret = device.get('device_secret', '')
            new_secret = generate_device_secret()
            device['device_secret'] = new_secret
            
            # إضافة أمر تحديث المفتاح
            command = {
                "type": "config",
                "action": "rotate_secret",
                "new_secret": new_secret,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "processed": False
            }
            device.setdefault('pending_commands', []).append(command)
            
            device['fast_mode'] = True
            device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
            
            await state_manager.set_device(device_id, device)
            
            await audit.log(
                "secret_rotation", "security",
                {"device_id": device_id},
                user_id=update.effective_user.id,
                device_id=device_id
            )
            
            name = device.get('name', device_id)
            logger.info(f"🔐 Secret rotated for {device_id}")
            
            await query.answer("✅ تم تدوير المفتاح")
            await query.edit_message_text(
                f"🔐 *تم تدوير المفتاح*\n\n"
                f"📱 {name}\n\n"
                f"المفتاح الجديد:\n`{new_secret}`\n\n"
                "⚠️ سيتم إرسال المفتاح الجديد للجهاز",
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error in rotate secret callback: {e}")
            await query.answer("❌ حدث خطأ", show_alert=True)
    
    async def _handle_text(self, update: Update, context: ContextTypes.DEFAULT_TYPE):
        """معالجة الرسائل النصية"""
        try:
            user_id = update.effective_user.id
            if not self._is_authorized(user_id):
                return
            
            awaiting = context.user_data.get('awaiting_rename')
            if not awaiting:
                return
            
            new_name = update.message.text.strip()
            if not 1 <= len(new_name) <= 30:
                await update.message.reply_text("❌ الاسم يجب أن يكون 1-30 حرف")
                return
            
            device_id = awaiting['device_id']
            device = await state_manager.get_device(device_id)
            
            if not device:
                await update.message.reply_text("❌ الجهاز غير موجود")
                context.user_data.pop('awaiting_rename', None)
                return
            
            if awaiting['type'] == 'output':
                output_index = awaiting['output_index']
                
                output_names = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])
                old_name = output_names[output_index] if output_index < len(output_names) else f'مخرج {output_index+1}'
                
                while len(output_names) <= output_index:
                    output_names.append(f'مخرج {len(output_names)+1}')
                output_names[output_index] = new_name
                device['output_names'] = output_names
                
                command = {
                    "type": "config",
                    "action": "rename_output",
                    "index": output_index,
                    "new_name": new_name,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "processed": False
                }
                device.setdefault('pending_commands', []).append(command)
                
                device['fast_mode'] = True
                device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=20)).isoformat()
                
                await state_manager.set_device(device_id, device)
                
                await audit.log(
                    "output_rename", "device",
                    {"output_index": output_index, "old_name": old_name, "new_name": new_name},
                    user_id=user_id,
                    device_id=device_id
                )
                
                await update.message.reply_text(
                    f"✅ تم تغيير اسم المخرج {output_index + 1}\n"
                    f"من: `{old_name}`\n"
                    f"إلى: `{new_name}`",
                    parse_mode='Markdown'
                )
                
            elif awaiting['type'] == 'device':
                old_name = device.get('name', device_id)
                device['name'] = new_name
                
                command = {
                    "type": "config",
                    "action": "rename_device",
                    "new_name": new_name,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "processed": False
                }
                device.setdefault('pending_commands', []).append(command)
                
                device['fast_mode'] = True
                device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=20)).isoformat()
                
                await state_manager.set_device(device_id, device)
                
                await audit.log(
                    "device_rename", "device",
                    {"old_name": old_name, "new_name": new_name},
                    user_id=user_id,
                    device_id=device_id
                )
                
                await update.message.reply_text(
                    f"✅ تم تغيير اسم الجهاز\n"
                    f"من: `{old_name}`\n"
                    f"إلى: `{new_name}`",
                    parse_mode='Markdown'
                )
            
            context.user_data.pop('awaiting_rename', None)
            
        except Exception as e:
            logger.error(f"❌ Error in handle text: {e}")
    
    # ═══════════════════════════════════════════════════════════════════════════
    # 🖥️ UI HELPERS
    # ═══════════════════════════════════════════════════════════════════════════
    
    async def _update_control_ui(self, query, device_id: str):
        """تحديث واجهة التحكم"""
        try:
            device = await state_manager.get_device(device_id)
            if not device:
                return
            
            keyboard = []
            outputs = device.get('outputs', [False] * 8)
            output_names = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])
            button_types = device.get('button_types', ['switch'] * 8)
            
            for i in range(min(len(outputs), 8)):
                output_name = output_names[i] if i < len(output_names) else f'مخرج {i+1}'
                button_type = button_types[i] if i < len(button_types) else 'switch'
                
                if button_type == 'push':
                    button_text = f"👆 {output_name}"
                    callback_data = f"push:{device_id}:{i}"
                else:
                    state_emoji = "🟢" if outputs[i] else "🔴"
                    button_text = f"{state_emoji} {output_name}"
                    callback_data = f"toggle:{device_id}:{i}"
                
                keyboard.append([InlineKeyboardButton(button_text, callback_data=callback_data)])
            
            keyboard.append([
                InlineKeyboardButton("🔄 تحديث", callback_data=f"refresh:{device_id}"),
                InlineKeyboardButton("🔙 رجوع", callback_data="back_to_main")
            ])
            
            status = "🟢 متصل" if device.get('online') else "🔴 غير متصل"
            active = sum(1 for i, s in enumerate(outputs) if s and button_types[i] == 'switch')
            switches = sum(1 for t in button_types if t == 'switch')
            name = device.get('name', device_id)
            location = device.get('location', 'غير محدد')
            
            await query.edit_message_text(
                f"*🕹️ {name}*\n\n"
                f"📍 {location}\n"
                f"📶 {status}\n"
                f"⚡ {active}/{switches} نشط\n\n"
                "اختر المخرج:",
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except BadRequest as e:
            if "message is not modified" not in str(e).lower():
                logger.warning(f"⚠️ UI update error: {e}")
        except Exception as e:
            logger.error(f"❌ Error updating UI: {e}")
    
    async def _show_config_menu(self, query, device_id: str):
        """عرض قائمة الإعدادات"""
        try:
            device = await state_manager.get_device(device_id)
            if not device:
                await query.edit_message_text("❌ الجهاز غير موجود")
                return
            
            name = device.get('name', device_id)
            output_names = device.get('output_names', [f'مخرج {i+1}' for i in range(8)])
            button_types = device.get('button_types', ['switch'] * 8)
            gpio_pins = device.get('gpio_pins', [4, 13, 14, 18, 19, 23, 25, 26])
            outputs = device.get('outputs', [False] * 8)
            
            text = f"⚙️ *إعدادات {name}*\n"
            text += f"🆔 `{device_id}`\n\n"
            text += "📋 *المخارج:*\n\n"
            
            for i in range(8):
                type_emoji = "👆" if button_types[i] == 'push' else "🔀"
                gpio = gpio_pins[i] if i < len(gpio_pins) else "?"
                state = "⚪" if button_types[i] == 'push' else ("🟢" if outputs[i] else "🔴")
                name_i = output_names[i] if i < len(output_names) else f'مخرج {i+1}'
                text += f"{i+1}. {name_i} | GPIO:{gpio} | {type_emoji} | {state}\n"
            
            text += "\n📝 اختر المخرج:"
            
            keyboard = []
            for i in range(8):
                type_emoji = "👆" if button_types[i] == 'push' else "🔀"
                gpio = gpio_pins[i] if i < len(gpio_pins) else "?"
                name_i = output_names[i] if i < len(output_names) else f'مخرج {i+1}'
                keyboard.append([InlineKeyboardButton(
                    f"{i+1}. {name_i} (GPIO:{gpio}) {type_emoji}",
                    callback_data=f"edit_out:{device_id}:{i}"
                )])
            
            keyboard.append([InlineKeyboardButton("✏️ تغيير اسم الجهاز", callback_data=f"rename_dev:{device_id}")])
            keyboard.append([InlineKeyboardButton("🔄 إعادة تشغيل", callback_data=f"restart:{device_id}")])
            keyboard.append([InlineKeyboardButton("🔙 رجوع", callback_data="back_to_main")])
            
            await query.edit_message_text(
                text,
                reply_markup=InlineKeyboardMarkup(keyboard),
                parse_mode='Markdown'
            )
            
        except Exception as e:
            logger.error(f"❌ Error showing config menu: {e}")

# إنشاء مدير البوت
bot_manager = TelegramBotManager()

# ═══════════════════════════════════════════════════════════════════════════════
# 🚀 FASTAPI APPLICATION
# ═══════════════════════════════════════════════════════════════════════════════

@asynccontextmanager
async def lifespan(app: FastAPI):
    """دورة حياة التطبيق"""
    try:
        logger.info("🚀 Starting IoT Platform v6.0...")
        
        # الاتصال بـ Redis
        await state_manager.connect_redis()
        
        # تحميل الأجهزة
        await load_device_configs()
        
        # تهيئة البوت
        if await bot_manager.initialize():
            await bot_manager.setup_webhook()
        
        logger.info("✅ Platform started successfully")
        
        yield
        
    except Exception as e:
        logger.error(f"❌ Startup error: {e}")
        yield
    finally:
        logger.info("🛑 Shutting down...")
        await bot_manager.remove_webhook()
        await state_manager.disconnect_redis()
        logger.info("✅ Shutdown complete")

app = FastAPI(
    title="ESP32 Industrial IoT Platform",
    description="منصة IoT صناعية متكاملة مع دعم HMAC و Redis",
    version="6.0.0",
    lifespan=lifespan
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 API ENDPOINTS - V1
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/")
async def root():
    """الصفحة الرئيسية"""
    total, online = await state_manager.get_device_count()
    
    return {
        "platform": "ESP32 Industrial IoT Platform",
        "version": "6.0.0",
        "status": "running",
        "devices": {"total": total, "online": online},
        "security": {
            "hmac_enabled": HMAC_ENABLED,
            "redis_connected": state_manager._redis_connected
        },
        "telegram": {
            "status": bot_manager.status,
            "webhook": bot_manager.webhook_set
        }
    }

@app.get("/health")
async def health():
    """فحص الصحة"""
    total, online = await state_manager.get_device_count()
    
    return {
        "status": "healthy",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "components": {
            "devices": {"total": total, "online": online},
            "redis": "connected" if state_manager._redis_connected else "local",
            "telegram": bot_manager.status,
            "circuit_breaker": telegram_circuit.state.value
        }
    }

@app.get("/metrics")
async def metrics():
    """Prometheus metrics"""
    if PROMETHEUS_AVAILABLE:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
    return {"error": "Prometheus not available"}

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 ESP32 HEARTBEAT ENDPOINT - مع HMAC
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v1/esp32/heartbeat")
@app.post("/api/esp32/heartbeat")  # للتوافق مع الإصدارات السابقة
async def esp32_heartbeat(data: HeartbeatData, request: Request):
    """
    نقطة نهاية heartbeat مع دعم HMAC
    """
    start_time = time.time()
    client_ip = request.client.host if request.client else "unknown"
    
    try:
        device_id = data.device_id
        
        # ══════════════════════════════════════════════════════════════════════
        # 1. Rate Limiting
        # ══════════════════════════════════════════════════════════════════════
        if not await state_manager.check_rate_limit(f"device:{device_id}", 10, 60):
            logger.warning(f"⚠️ Rate limited: {device_id}")
            raise HTTPException(status_code=429, detail="Rate limited")
        
        # ══════════════════════════════════════════════════════════════════════
        # 2. الحصول على الجهاز
        # ══════════════════════════════════════════════════════════════════════
        device = await state_manager.get_device(device_id)
        
        # ══════════════════════════════════════════════════════════════════════
        # 3. جهاز جديد - تسجيل تلقائي
        # ══════════════════════════════════════════════════════════════════════
        if not device:
            logger.info(f"🆕 New device registration: {device_id}")
            
            new_secret = generate_device_secret()
            
            device = {
                'id': device_id,
                'name': data.device_name or f"ESP32 {device_id}",
                'url': f"http://{data.ip_address}",
                'location': "مكتشف تلقائياً",
                'device_secret': new_secret,
                'outputs': data.outputs[:8] if len(data.outputs) >= 8 else data.outputs + [False] * (8 - len(data.outputs)),
                'output_names': data.output_names or [f'مخرج {i+1}' for i in range(8)],
                'button_types': data.button_types or ['switch'] * 8,
                'gpio_pins': data.gpio_pins or [4, 13, 14, 18, 19, 23, 25, 26],
                'online': True,
                'last_heartbeat': data.timestamp,
                'last_update': datetime.now(timezone.utc).isoformat(),
                'pending_commands': [],
                'fast_mode': False,
                'fast_mode_until': None,
                'error_count': 0,
                'wifi_strength': data.wifi_strength,
                'free_memory': data.free_memory,
                'uptime': data.uptime,
                'ip_address': data.ip_address,
                'firmware_version': data.firmware_version,
                'deleted': False
            }
            
            await state_manager.set_device(device_id, device)
            
            await audit.log(
                "device_registered", "device",
                {"device_id": device_id, "ip": data.ip_address},
                device_id=device_id,
                ip_address=client_ip
            )
            
            logger.info(f"✅ Device registered: {device_id}")
            
            return {
                "status": "registered",
                "device_id": device_id,
                "device_secret": new_secret,
                "message": "Device registered successfully. Save the secret!",
                "commands": [],
                "fast_mode": False,
                "next_heartbeat_ms": 15000
            }
        
        # ══════════════════════════════════════════════════════════════════════
        # 4. التحقق من HMAC (إذا مفعل)
        # ══════════════════════════════════════════════════════════════════════
        if HMAC_ENABLED and data.signature:
            device_secret = device.get('device_secret', '')
            
            if device_secret:
                # التحقق من nonce أولاً
                if data.nonce:
                    if not await state_manager.validate_nonce(device_id, data.nonce):
                        logger.warning(f"🔐 Nonce replay detected: {device_id}")
                        if PROMETHEUS_AVAILABLE:
                            HMAC_FAILURES.labels(device_id=device_id).inc()
                        raise HTTPException(status_code=401, detail="Nonce replay detected")
                
                # التحقق من التوقيع
                payload_dict = data.model_dump()
                if not verify_hmac(device_secret, payload_dict, data.signature):
                    logger.warning(f"🔐 HMAC verification failed: {device_id}")
                    if PROMETHEUS_AVAILABLE:
                        HMAC_FAILURES.labels(device_id=device_id).inc()
                    
                    # زيادة عداد الأخطاء
                    device['error_count'] = device.get('error_count', 0) + 1
                    await state_manager.set_device(device_id, device)
                    
                    raise HTTPException(status_code=401, detail="HMAC verification failed")
        
        # ══════════════════════════════════════════════════════════════════════
        # 5. تحديث بيانات الجهاز
        # ══════════════════════════════════════════════════════════════════════
        
        # تحديث ذكي للمخارج
        pending_indices = set()
        for cmd in device.get('pending_commands', []):
            if not cmd.get('processed', False) and 'index' in cmd:
                pending_indices.add(cmd['index'])
        
        button_types = device.get('button_types', ['switch'] * 8)
        
        new_outputs = device.get('outputs', [False] * 8).copy()
        for i in range(min(len(data.outputs), 8)):
            if i not in pending_indices:
                if button_types[i] == 'push':
                    new_outputs[i] = False  # أزرار الضغط دائماً OFF
                else:
                    new_outputs[i] = data.outputs[i]
        
        device['outputs'] = new_outputs
        device['online'] = True
        device['last_heartbeat'] = data.timestamp
        device['last_update'] = datetime.now(timezone.utc).isoformat()
        device['wifi_strength'] = data.wifi_strength
        device['free_memory'] = data.free_memory
        device['uptime'] = data.uptime
        device['ip_address'] = data.ip_address
        device['error_count'] = 0  # إعادة تعيين عداد الأخطاء
        
        if data.device_name:
            device['name'] = data.device_name
        if data.firmware_version:
            device['firmware_version'] = data.firmware_version
        if data.output_names:
            device['output_names'] = data.output_names
        if data.button_types:
            device['button_types'] = data.button_types
        if data.gpio_pins:
            device['gpio_pins'] = data.gpio_pins
        
        # ══════════════════════════════════════════════════════════════════════
        # 6. جمع الأوامر المعلقة
        # ══════════════════════════════════════════════════════════════════════
        pending_commands = device.get('pending_commands', [])
        commands_to_send = [cmd for cmd in pending_commands if not cmd.get('processed', False)]
        
        # وضع علامة processed
        for cmd in commands_to_send:
            cmd['processed'] = True
        
        # تنظيف الأوامر القديمة
        current_time = datetime.now(timezone.utc)
        device['pending_commands'] = [
            cmd for cmd in pending_commands
            if not cmd.get('processed', False) or
            (current_time - datetime.fromisoformat(cmd['timestamp'].replace('Z', '+00:00'))).total_seconds() < 60
        ]
        
        # ══════════════════════════════════════════════════════════════════════
        # 7. حساب Fast Mode
        # ══════════════════════════════════════════════════════════════════════
        fast_mode = False
        has_pending = len([c for c in device['pending_commands'] if not c.get('processed', False)]) > 0
        
        if device.get('fast_mode') and device.get('fast_mode_until'):
            try:
                until = datetime.fromisoformat(device['fast_mode_until'].replace('Z', '+00:00'))
                if current_time < until:
                    fast_mode = True
                else:
                    device['fast_mode'] = False
                    device['fast_mode_until'] = None
            except:
                pass
        
        if has_pending:
            fast_mode = True
        
        # ══════════════════════════════════════════════════════════════════════
        # 8. حفظ الحالة
        # ══════════════════════════════════════════════════════════════════════
        await state_manager.set_device(device_id, device)
        
        response_time = time.time() - start_time
        
        if commands_to_send:
            logger.info(f"📤 Sending {len(commands_to_send)} commands to {device_id}")
        
        return {
            "status": "success",
            "message": f"Processed in {response_time:.3f}s",
            "commands": commands_to_send,
            "fast_mode": fast_mode,
            "next_heartbeat_ms": 5000 if fast_mode else 15000
        }
        
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"❌ Heartbeat error: {e}")
        return {
            "status": "error",
            "message": str(e),
            "commands": [],
            "fast_mode": False,
            "next_heartbeat_ms": 15000
        }

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 DEVICE MANAGEMENT ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/api/v1/devices")
@app.get("/api/devices")
async def get_devices():
    """الحصول على جميع الأجهزة"""
    devices = await state_manager.get_all_devices()
    
    devices_list = []
    for device_id, device in devices.items():
        devices_list.append({
            'id': device_id,
            'name': device.get('name', device_id),
            'location': device.get('location', 'غير محدد'),
            'online': device.get('online', False),
            'outputs': device.get('outputs', [False] * 8),
            'output_names': device.get('output_names', [f'مخرج {i+1}' for i in range(8)]),
            'button_types': device.get('button_types', ['switch'] * 8),
            'gpio_pins': device.get('gpio_pins', []),
            'wifi_strength': device.get('wifi_strength', 0),
            'free_memory': device.get('free_memory', 0),
            'uptime': device.get('uptime', 0),
            'firmware_version': device.get('firmware_version'),
            'last_update': device.get('last_update'),
            'pending_commands_count': len([c for c in device.get('pending_commands', []) if not c.get('processed', False)])
        })
    
    total, online = await state_manager.get_device_count()
    
    return {
        "total": total,
        "online": online,
        "devices": devices_list
    }

@app.get("/api/v1/devices/{device_id}")
async def get_device(device_id: str):
    """الحصول على جهاز محدد"""
    device = await state_manager.get_device(device_id)
    
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    
    return {
        'id': device_id,
        'name': device.get('name', device_id),
        'location': device.get('location', 'غير محدد'),
        'online': device.get('online', False),
        'outputs': device.get('outputs', [False] * 8),
        'output_names': device.get('output_names', [f'مخرج {i+1}' for i in range(8)]),
        'button_types': device.get('button_types', ['switch'] * 8),
        'gpio_pins': device.get('gpio_pins', []),
        'wifi_strength': device.get('wifi_strength', 0),
        'free_memory': device.get('free_memory', 0),
        'uptime': device.get('uptime', 0),
        'firmware_version': device.get('firmware_version'),
        'last_heartbeat': device.get('last_heartbeat'),
        'last_update': device.get('last_update')
    }

@app.delete("/api/v1/devices/{device_id}")
async def delete_device(device_id: str, hard: bool = False):
    """حذف جهاز (soft delete افتراضياً)"""
    device = await state_manager.get_device(device_id)
    
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    
    await state_manager.delete_device(device_id, soft=not hard)
    
    await audit.log(
        "device_deleted", "device",
        {"device_id": device_id, "hard_delete": hard},
        device_id=device_id
    )
    
    return {"status": "deleted", "device_id": device_id, "hard_delete": hard}

@app.post("/api/v1/devices/{device_id}/secret/rotate")
async def rotate_device_secret(device_id: str, data: DeviceSecretRotate):
    """تدوير مفتاح الجهاز"""
    device = await state_manager.get_device(device_id)
    
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    
    current_secret = device.get('device_secret', '')
    
    if not hmac.compare_digest(current_secret, data.current_secret):
        raise HTTPException(status_code=401, detail="Invalid current secret")
    
    new_secret = generate_device_secret()
    device['device_secret'] = new_secret
    
    # إضافة أمر تحديث المفتاح للجهاز
    command = {
        "type": "config",
        "action": "rotate_secret",
        "new_secret": new_secret,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "processed": False
    }
    device.setdefault('pending_commands', []).append(command)
    
    device['fast_mode'] = True
    device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    
    await state_manager.set_device(device_id, device)
    
    await audit.log(
        "secret_rotated", "security",
        {"device_id": device_id},
        device_id=device_id
    )
    
    return {
        "status": "rotated",
        "device_id": device_id,
        "new_secret": new_secret,
        "message": "Secret rotated. Update device configuration!"
    }

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 COMMAND ENDPOINT
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/api/v1/command")
@app.post("/api/command")
async def send_command(request: CommandRequest):
    """إرسال أمر للجهاز"""
    start_time = time.time()
    
    # التحقق من idempotency
    if request.idempotency_key:
        existing = await state_manager.check_idempotency(request.idempotency_key)
        if existing:
            return existing
    
    device = await state_manager.get_device(request.device_id)
    
    if not device:
        raise HTTPException(status_code=404, detail="Device not found")
    
    if not device.get('online', False):
        # إضافة للـ DLQ
        await dlq.add(
            request.device_id,
            {"type": request.command_type, "index": request.output_index},
            "Device offline"
        )
        raise HTTPException(status_code=400, detail="Device offline - command queued in DLQ")
    
    # تحديث الحالة
    outputs = device.get('outputs', [False] * 8)
    new_state = (request.command_type.lower() == 'on')
    
    if request.command_type.lower() != 'push':
        outputs[request.output_index] = new_state
        device['outputs'] = outputs
    
    # إضافة الأمر
    command = {
        "type": request.command_type.lower(),
        "index": request.output_index,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "processed": False
    }
    device.setdefault('pending_commands', []).append(command)
    
    device['fast_mode'] = True
    device['fast_mode_until'] = (datetime.now(timezone.utc) + timedelta(seconds=30)).isoformat()
    
    await state_manager.set_device(request.device_id, device)
    
    if PROMETHEUS_AVAILABLE:
        COMMANDS_SENT.labels(device_id=request.device_id, source="api").inc()
    
    await audit.log(
        "command_sent", "device",
        {"command_type": request.command_type, "output_index": request.output_index},
        device_id=request.device_id
    )
    
    response_time = time.time() - start_time
    
    result = {
        "status": "success",
        "device_id": request.device_id,
        "command_type": request.command_type,
        "output_index": request.output_index,
        "response_time": f"{response_time:.3f}s"
    }
    
    # حفظ نتيجة idempotency
    if request.idempotency_key:
        await state_manager.set_idempotency(request.idempotency_key, result)
    
    return result

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 TELEGRAM WEBHOOK
# ═══════════════════════════════════════════════════════════════════════════════

@app.post("/webhook")
async def telegram_webhook(request: Request):
    """Telegram Webhook endpoint"""
    start_time = time.time()
    
    try:
        data = await request.json()
        update_id = data.get('update_id', 'unknown')
        
        success = await bot_manager.process_update(data)
        
        processing_time = time.time() - start_time
        
        if PROMETHEUS_AVAILABLE:
            TELEGRAM_MESSAGES.labels(type="webhook").inc()
        
        if success:
            logger.debug(f"✅ Webhook {update_id} processed in {processing_time:.3f}s")
            return {"status": "success"}
        else:
            return {"status": "failed"}
            
    except Exception as e:
        logger.error(f"❌ Webhook error: {e}")
        return {"status": "error"}

# ═══════════════════════════════════════════════════════════════════════════════
# 📡 ADMIN ENDPOINTS
# ═══════════════════════════════════════════════════════════════════════════════

@app.get("/api/v1/admin/audit")
async def get_audit_logs(limit: int = 100, action: Optional[str] = None):
    """الحصول على سجلات التدقيق"""
    logs = await audit.get_recent(limit, action)
    return {"count": len(logs), "logs": logs}

@app.get("/api/v1/admin/dlq")
async def get_dlq():
    """الحصول على Dead Letter Queue"""
    pending = await dlq.get_pending()
    return {"count": len(pending), "entries": pending}

@app.post("/api/v1/admin/dlq/retry")
async def retry_dlq():
    """إعادة محاولة الأوامر الفاشلة"""
    await dlq.retry_pending()
    return {"status": "retry_initiated"}

@app.get("/api/v1/admin/stats")
async def get_stats():
    """إحصائيات النظام"""
    total, online = await state_manager.get_device_count()
    
    return {
        "devices": {
            "total": total,
            "online": online,
            "offline": total - online
        },
        "telegram": {
            "status": bot_manager.status,
            "webhook": bot_manager.webhook_set
        },
        "redis_connected": state_manager._redis_connected,
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
