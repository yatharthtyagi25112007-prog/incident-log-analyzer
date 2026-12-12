# Viva notes: be able to explain every choice

The rubric rewards explaining AI-generated code and improving it yourself. Read each file once, run the tests, and
do at least two of the "make a change yourself" tasks below before the viva.

## 30-second pitch
Logs are huge and repetitive; LLM tokens cost money and add latency. A deterministic pre-processor turns ~25k tokens
of raw logs into ~400 tokens of evidence (first/last time, counts, severity, one example). The LLM only reasons over
that, returns schema-validated JSON, and a rule-based fallback keeps the tool useful if the API is down.

## Likely questions
- **Why Python/FastAPI?** Strong text processing (`re`, `collections`), Pydantic for structured output, one service
  serves API and UI (no CORS, no build step).
- **Why not send raw logs to the model?** Cost, latency, context limits, and noise hides the signal.
- **Why mask numbers and IDs?** So the same error with different request IDs becomes one pattern with a count.
- **Why keep 502/504 but mask other numbers?** Different status codes mean different failures. They are kept only in
  an HTTP context so `rows=504` does not split a cluster (a real bug found while testing).
- **Why keep rare deploy/restart events?** They are often the trigger but rank low by severity and count.
- **Why anchor the time window to the log's newest line?** Post-mortems use old logs; a wall-clock "last hour" would be empty.
- **Why a Pydantic schema plus normalisation?** The schema constrains the model; normalisation still guards against
  bad values (for example severity "fatal") because model output is untrusted.
- **How do you handle prompt injection?** Logs sit in `<logs>` tags and the system prompt says they are data; output
  is schema-validated and rendered with `textContent`, so injected text cannot run code or markup.
- **What if Gemini fails?** `analyze_condensed_logs` catches any exception and returns the rule-based analysis,
  labelled `fallback`, with only the exception class in the message.
- **How do you measure accuracy?** `test_evaluation.py`: 5 planted incidents, the rank-1 hypothesis must contain an
  expected keyword. Limits: tiny test set, keyword matching, and the rule-based mode is hand-tuned (say this honestly).
- **Security?** env vars, `.gitignore`, `.env.example`, payload cap, rate limit, redaction, CSP, non-root Docker.

## Make a change yourself (shows ownership)
1. Add a 6th scenario in `scripts/generate_sample_logs.py` (for example disk full), a rule in `RULES`, and an entry
   in `EXPECTED_CAUSES`.
2. Change the severity weights or `MAX_CHANGE_EVENTS` and observe how the condensed output changes.
3. Add a timestamp format (syslog `Dec  3 10:14:01`) and a test for it.
4. Replace the in-memory rate limiter with a per-API-key limit.
