FROM ghcr.io/astral-sh/uv:python3.13-trixie

# uv.lock pins packages to mirrors.aliyun.com. Where that mirror is unreachable, build with
#   docker build --build-arg PYPI_INDEX=https://pypi.org/simple -t cairn-app:... .
# which re-resolves the lock against that index inside the build (the repository lock is unchanged).
ARG PYPI_INDEX=https://mirrors.aliyun.com/pypi/simple/

COPY ./cairn/pyproject.toml /cairn/pyproject.toml
COPY ./cairn/uv.lock /cairn/uv.lock
WORKDIR /cairn
RUN if [ "$PYPI_INDEX" != "https://mirrors.aliyun.com/pypi/simple/" ]; then \
      uv lock --default-index "$PYPI_INDEX" && cp uv.lock /tmp/uv.lock.override; \
    fi \
 && uv sync --frozen --no-install-project --default-index "$PYPI_INDEX"

COPY ./cairn /cairn
RUN if [ -f /tmp/uv.lock.override ]; then cp /tmp/uv.lock.override uv.lock; fi \
 && uv sync --frozen --default-index "$PYPI_INDEX"

ENV TZ=Asia/Shanghai