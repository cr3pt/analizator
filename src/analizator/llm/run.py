# FILE: src/analizator/llm/run.py
"""One assistant query: context -> prompt -> local model -> checked answer -> case + audit (§7.7)."""
import hashlib
import json
import time
from collections.abc import Sequence
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from analizator.llm import context
from analizator.llm.answer import Answer, parse
from analizator.llm.provider import LlmProvider
from analizator.llm.tasks import ANSWER_SCHEMA, messages
from analizator.llm.types import LlmError, Task

if TYPE_CHECKING:
    from analizator.commands import Case

MAX_TOKENS = 4096


def technique_name(tid: str) -> str | None:
    from analizator.detect.attack import TECHNIQUES
    from analizator.rules.installed import attack_catalogue

    t = attack_catalogue().get(tid)
    if isinstance(t, dict) and isinstance(t.get("name"), str):
        return str(t["name"])
    return TECHNIQUES[tid][0] if tid in TECHNIQUES else None


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def ask(case: Case, provider: LlmProvider, task: Task, question: str | None = None,
        artifact_id: int | None = None, budget: int = 48_000, language: str = "en",
        timeout_s: float = 300, *, include_notes: bool = True,
        include_details: bool = True, artifact_ids: Sequence[int] = (),
        files: Sequence[dict[str, Any]] = ()) -> tuple[int, Answer]:
    ctx = context.build(case.dir / "case.db", task, question, artifact_id, budget,
                        include_notes=include_notes, include_details=include_details,
                        artifact_ids=artifact_ids, files=files)
    msgs = messages(task, ctx, question, language)
    prompt = json.dumps([{"role": m.role, "content": m.content} for m in msgs],
                        ensure_ascii=False)
    base = {"provider": provider.name, "endpoint": provider.endpoint, "model": provider.model,
            "task": task, "prompt_sha256": _sha(prompt), "temperature": 0, "seed": 0,
            "language": language, "selection": ctx.selection}
    try:
        reply = provider.complete(msgs, ANSWER_SCHEMA, MAX_TOKENS, timeout_s)
    except LlmError as e:
        case.audit.append(case.examiner, "llm_query_failed", f"llm:{task}",
                          details={**base, "error": e.kind, "message": str(e)[:300]})
        raise
    answer = parse(reply.text, ctx, technique_name)
    if task in ("explain_selected", "explain_files"):
        notices = []
        for field, en, pl in (
            ("omitted", "Records omitted to fit the model context", "Rekordy pominięte ze względu na limit kontekstu"),
            ("unknown_scope", "Same-path records excluded because their source scope is unknown",
             "Rekordy o tej samej ścieżce pominięte z powodu nieznanego źródła"),
            ("shortened", "Records with shortened details", "Rekordy ze skróconymi szczegółami"),
            ("vm_omitted", "VM reports omitted or unavailable", "Raporty VM pominięte lub niedostępne"),
        ):
            if count := ctx.selection[field]:
                notices.append(f"{pl if language == 'pl' else en}: {count}")
        if notices:
            answer = replace(answer, gaps=[*notices, *answer.gaps])
    refs = sorted(ctx.refs, key=lambda r: (r[0], int(r[1:])))
    answer_id = case.db.add_llm_answer({
        "created_ns": time.time_ns(), "task": task, "question": question,
        "artifact_id": artifact_id, "provider": provider.name, "endpoint": provider.endpoint,
        "model": reply.model, "prompt": prompt, "prompt_sha256": base["prompt_sha256"],
        "reply": reply.text, "reply_sha256": _sha(reply.text),
        "answer_json": json.dumps(answer.to_json(), ensure_ascii=False),
        "context_refs": json.dumps(refs), "selection": json.dumps(ctx.selection),
        "examiner": case.examiner,
    })
    case.audit.append(case.examiner, "llm_query", f"llm_answers:{answer_id}",
                      sha256=_sha(reply.text), details={
                          **base, "model": reply.model, "reply_sha256": _sha(reply.text),
                          "http_body_sha256": reply.raw_sha256, "context_refs": refs,
                          "finish_reason": reply.finish_reason,
                          "prompt_tokens": reply.prompt_tokens,
                          "completion_tokens": reply.completion_tokens,
                          "dropped_refs": answer.dropped_refs,
                          "dropped_tids": answer.dropped_tids,
                          "parse_error": answer.parse_error})
    return answer_id, answer
