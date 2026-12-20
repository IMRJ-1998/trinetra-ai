"""GBNF grammars for the 0.5B chat path (llama-cpp-python). Plain strings, no model involved.

ASCII_GRAMMAR       blocks CJK / any non-ASCII output (the model sometimes leaks Chinese tokens).
bullets_grammar(n)  forces EXACTLY n flat bullet lines ("- text"), nothing before or after.
grammar_text_for_message(msg) picks the bullet grammar when the user asked for "N bullets",
otherwise the ASCII grammar. Grammars guarantee FORMAT, not correctness of the content.

Use (llm_inference.py, chat branch only; the Tier 2 JSON grammar is untouched):
    from llama_cpp import LlamaGrammar
    g = LlamaGrammar.from_string(grammar_text_for_message(msg))
    llm._llm.create_chat_completion(messages=..., grammar=g, ...)
"""
import re

ASCII_GRAMMAR = r"root ::= [\x09\x0A\x20-\x7E]+" + "\n"

_NUM = {"two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8}
_BUL = re.compile(
    r"\b(?:exactly\s+)?(\d{1,2}|two|three|four|five|six|seven|eight)[\s-]*(?:flat\s+)?bullet(?:[\s-]*points?|s)?\b",
    re.I)


def detect_bullet_count(msg):
    m = _BUL.search(msg or "")
    if not m:
        return None
    tok = m.group(1).lower()
    n = int(tok) if tok.isdigit() else _NUM[tok]
    return n if 2 <= n <= 10 else None


def bullets_grammar(n):
    if not 1 <= n <= 10:
        raise ValueError("n must be 1..10")
    return ("root ::= " + " ".join(["line"] * n) + "\n"
            'line ::= "- " text "\\n"\n'
            r"text ::= [\x21-\x7E] [\x20-\x7E]*" + "\n")


def grammar_text_for_message(msg):
    n = detect_bullet_count(msg)
    return bullets_grammar(n) if n else ASCII_GRAMMAR
