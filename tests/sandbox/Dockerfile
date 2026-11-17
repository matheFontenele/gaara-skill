# Batch 5 sandbox: runs the whole suite without a real Fail2ban and without network.
#
# Build from the repository root:
#   docker build -f tests/sandbox/Dockerfile -t gaara-sandbox .
#
# Run:
#   docker run --rm --network none gaara-sandbox
#
# The tests use a fake Fail2ban client in a temporary directory. No
# jail, firewall or host configuration is touched.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1
WORKDIR /work

COPY assets ./assets
COPY references ./references
COPY scripts ./scripts
COPY tests ./tests
COPY SKILL.md ./

RUN chmod +x scripts/*.py scripts/*.sh

CMD ["python3", "-m", "unittest", "discover", "-s", "tests", "-p", "test_*.py", "-v"]
