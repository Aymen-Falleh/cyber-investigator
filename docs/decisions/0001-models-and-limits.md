# 1. Gemini Flash-Lite first, Groq as fallback

**Date:** 2026-12-27

**Measured:** Groq's response headers for `openai/gpt-oss-120b` report 100 requests per day and 8,000 tokens per minute on our key. Gemini does not report its free limits in headers; third-party sites say about 500 requests per day for Flash-Lite and 20 for Flash.

**Decision:** Gemini Flash-Lite does extraction and investigation. Groq takes over when Gemini fails. Prompts stay under about 6,000 tokens so either provider can answer, and every call is cached.

**Consequence:** the built graph and recorded sample cases ship with the project, so a new user needs no quota to see it work.
