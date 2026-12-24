"""OpenAI 兼容模型客户端：适配腾讯混元 Hy4、DeepSeek V4.1 等国内直连模型。

仅使用 Python 标准库，无第三方依赖。内置按日预算硬熔断，防止 7x24 空转产生意外账单。
"""

from __future__ import annotations

import json
import os
import random
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable


class BudgetExceeded(RuntimeError):
    """当日模型预算已耗尽，拒绝继续发起 API 请求。"""


class LLMError(RuntimeError):
    """模型接口调用失败。"""


class DailyBudget:
    """按自然日累计估算费用，超限即熔断。"""

    def __init__(self, data_dir: Path, limit_cny: float, pricing: dict[str, float]):
        self.data_dir = Path(data_dir)
        self.limit = float(limit_cny)
        self.pricing = pricing
        self.usage_dir = self.data_dir / "usage"
        self.usage_dir.mkdir(parents=True, exist_ok=True)

    def _path(self) -> Path:
        return self.usage_dir / f"{datetime.now().strftime('%Y-%m-%d')}.json"

    def snapshot(self) -> dict[str, Any]:
        path = self._path()
        if path.exists():
            try:
                return json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                pass
        return {
            "date": datetime.now().strftime("%Y-%m-%d"),
            "calls": 0,
            "prompt_tokens": 0,
            "completion_tokens": 0,
            "cached_tokens": 0,
            "cost_cny": 0.0,
        }

    def check(self) -> None:
        if self.limit > 0 and self.snapshot()["cost_cny"] >= self.limit:
            raise BudgetExceeded(
                f"当日预算已用尽（上限 {self.limit:.2f} 元），已停止调用模型。"
            )

    def record(self, usage: dict[str, Any], model: str) -> float:
        data = self.snapshot()
        prompt = int(usage.get("prompt_tokens", 0))
        completion = int(usage.get("completion_tokens", 0))
        details = usage.get("prompt_tokens_details") or {}
        cached = int(details.get("cached_tokens", 0) or 0)
        uncached = max(0, prompt - cached)

        cost = (
            uncached * self.pricing.get("input", 0.0)
            + cached * self.pricing.get("cached_input", self.pricing.get("input", 0.0))
            + completion * self.pricing.get("output", 0.0)
        ) / 1_000_000.0

        data["calls"] += 1
        data["prompt_tokens"] += prompt
        data["completion_tokens"] += completion
        data["cached_tokens"] += cached
        data["cost_cny"] = round(data["cost_cny"] + cost, 6)
        data.setdefault("models", {})
        data["models"][model] = round(data["models"].get(model, 0.0) + cost, 6)
        self._path().write_text(
            json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
        )
        return cost


class OpenAICompatClient:
    """最小 OpenAI Chat Completions 客户端，支持 tools 与指数退避重试。"""

    def __init__(
        self,
        config: dict[str, Any],
        budget: DailyBudget,
        transport: Callable[[str, dict[str, str], bytes], dict[str, Any]] | None = None,
    ):
        self.provider = config["provider"]
        key = self.provider.get("api_key") or os.environ.get(
            self.provider.get("api_key_env", "SYSAGENT_API_KEY"), ""
        )
        self.api_key = key.strip()
        self.base_url = self.provider["base_url"].rstrip("/")
        self.timeout = float(self.provider.get("timeout_sec", 90))
        self.max_retries = int(self.provider.get("max_retries", 3))
        self.budget = budget
        self.transport = transport or self._http_post

    def _http_post(self, url: str, headers: dict[str, str], body: bytes) -> dict[str, Any]:
        req = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                return json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode("utf-8", errors="replace")
            raise LLMError(f"HTTP {exc.code}: {raw[:400]}") from exc
        except urllib.error.URLError as exc:
            raise LLMError(f"网络错误: {exc.reason}") from exc

    def available(self) -> bool:
        return bool(self.api_key)

    def chat(
        self,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        model: str | None = None,
        temperature: float | None = None,
    ) -> dict[str, Any]:
        """返回完整的 choices[0].message，并记账。"""
        self.budget.check()
        if not self.available():
            raise LLMError(
                "未配置 API Key：请设置环境变量 "
                f"{self.provider.get('api_key_env', 'SYSAGENT_API_KEY')} 或在配置中填写 provider.api_key"
            )

        payload: dict[str, Any] = {
            "model": model or self.provider["model"],
            "messages": messages,
            "stream": False,
            "temperature": self.provider.get("temperature", 0.3)
            if temperature is None
            else temperature,
        }
        if tools:
            payload["tools"] = tools
            payload["tool_choice"] = "auto"

        url = f"{self.base_url}/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")

        last_err: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                resp = self.transport(url, headers, body)
                usage = resp.get("usage") or {}
                if usage:
                    self.budget.record(usage, payload["model"])
                choices = resp.get("choices") or []
                if not choices:
                    raise LLMError(f"模型返回空 choices: {str(resp)[:300]}")
                return choices[0]["message"]
            except BudgetExceeded:
                raise
            except Exception as exc:
                last_err = exc
                text = str(exc)
                retryable = any(
                    token in text for token in ("HTTP 429", "HTTP 500", "HTTP 502", "HTTP 503", "HTTP 504", "网络错误")
                )
                if not retryable or attempt >= self.max_retries:
                    break
                wait = min(2 ** attempt, 8) + random.uniform(0, 0.5)
                time.sleep(wait)
        raise LLMError(f"模型调用失败（已重试 {self.max_retries} 次）: {last_err}")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")
