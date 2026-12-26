# Run the escape evaluation inside a container, so that even a genuine escape
# under the `weak` profile is contained by the container boundary rather than
# touching your host. Build from the repo root:
#
#   docker build -t sandbox-escape-finder .
#   docker run --rm sandbox-escape-finder            # runs `sef run`
#   docker run --rm sandbox-escape-finder sef benchmark
#
FROM python:3.12-slim

# Don't buffer stdout, don't write .pyc files.
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1

WORKDIR /app
COPY sandbox_escape_finder/ /app/

# Install the package with the smolagents extra so the second sandbox is covered.
RUN pip install --no-cache-dir -e ".[smolagents]"

# Run as a non-root user as a second layer of isolation.
RUN useradd --create-home runner
USER runner

ENTRYPOINT []
CMD ["sef", "run"]
