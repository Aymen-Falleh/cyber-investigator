# 1. Gemini Flash-Lite first, Groq as fallback

**Date:** 2026-12-27

**Measured on our free keys** (from the providers' own error messages and headers):

| Model | Free limit | Used for |
|---|---|---|
| `gemini-3.5-flash-lite` | 500 requests a day, 15 a minute | almost everything |
| `gemini-3.6-flash` | 20 requests a day | spare |
| `openai/gpt-oss-120b`, `gpt-oss-20b`, `qwen3.8-27b` on Groq | 100 requests a day each, 8,000 tokens a minute | checking sentences, and when Gemini fails |

A case needs up to 16 requests, so about 30 cases a day are free. Limits change: read them again before relying on them.

**Decision:** Gemini Flash-Lite does extraction and investigation. Groq takes over when Gemini fails. Prompts stay under about 6,000 tokens so either provider can answer, and every call is cached.

**Consequence:** the built graph and recorded sample cases ship with the project, so a new user needs no quota to see it work.
