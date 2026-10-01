from enum import Enum


class DeceptionAction(str, Enum):
    """Hành động Deception áp dụng cho kẻ tấn công."""
    NORMAL = "NORMAL"
    SLOW_RESPONSE = "SLOW_RESPONSE"
    MISLEADING_BANNER = "MISLEADING_BANNER"
    VULNERABLE_SERVICE = "VULNERABLE_SERVICE"
    HONEYTOKEN_DECEPTION = "HONEYTOKEN_DECEPTION"
