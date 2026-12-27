FROM node:24-bookworm-slim AS web
WORKDIR /web
COPY frontend/package.json frontend/package-lock.json ./
# Caches keep finished downloads, so a retry on a slow connection continues where it stopped.
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund --prefer-offline --fetch-retries=5
COPY frontend/ ./
RUN npm run build

FROM python:3.12-slim
COPY --from=ghcr.io/astral-sh/uv:0.11.3 /uv /bin/uv
WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PATH="/app/.venv/bin:$PATH" \
    UV_HTTP_TIMEOUT=300 UV_HTTP_RETRIES=8 UV_CONCURRENT_DOWNLOADS=3
COPY backend/pyproject.toml backend/uv.lock ./
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev --no-install-project
COPY backend/src ./src
RUN --mount=type=cache,target=/root/.cache/uv uv sync --frozen --no-dev
COPY --from=web /web/out ./static
# Made first: --chmod below would also apply to a new folder, and close it.
RUN mkdir embedder
# The small model that finds sentences by meaning (23 MB, Apache 2.0), checked to be this exact file.
ADD --chmod=644 --checksum=sha256:e6aa5e656466a73d7c3111e9a3378bd13e5b93af30eaac2b3f13fd56692589a1 \
    https://huggingface.co/Snowflake/snowflake-arctic-embed-xs/resolve/d8c86521100d3556476a063fc2342036d45c106f/onnx/model_int8.onnx ./embedder/
ADD --chmod=644 --checksum=sha256:91f1def9b9391fdabe028cd3f3fcc4efd34e5d1f08c3bf2de513ebb5911a1854 \
    https://huggingface.co/Snowflake/snowflake-arctic-embed-xs/resolve/d8c86521100d3556476a063fc2342036d45c106f/tokenizer.json ./embedder/
RUN useradd --system --uid 10001 app && mkdir data && chown app data
USER app
EXPOSE 8000
CMD ["uvicorn", "cyberinv.main:app", "--host", "0.0.0.0", "--port", "8000"]
