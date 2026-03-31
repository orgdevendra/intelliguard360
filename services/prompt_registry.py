from __future__ import annotations

from pathlib import Path


class PromptRegistry:
    """Loads and serves prompt templates from the prompts folder."""

    def __init__(self, prompts_dir: str) -> None:
        self.prompts_dir = Path(prompts_dir)
        self._cache: dict[str, str] = {}

    def load(self, name: str) -> str:
        if name in self._cache:
            return self._cache[name]

        prompt_file = self.prompts_dir / f"{name}.md"
        if not prompt_file.exists():
            return ""

        content = prompt_file.read_text(encoding="utf-8")
        self._cache[name] = content
        return content

    def preview(self, name: str, max_chars: int = 180) -> str:
        content = self.load(name)
        if not content:
            return ""
        compact = " ".join(content.split())
        return compact[:max_chars]

    def list_available(self) -> list[str]:
        if not self.prompts_dir.exists():
            return []
        return sorted(p.stem for p in self.prompts_dir.glob("*.md"))
