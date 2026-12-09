# syntax=docker/dockerfile:1
#
# The pqc-scan image: the engine plus every scanner, pinned. Build it with scripts/build-image.sh, which reads
# the image references below from pqcscan/data/tools.lock.json.
#
# The image needs no network at run time. Run it with --network none and the source mounted read-only:
#
#   docker run --rm --network none -v "$PWD:/src:ro" -v "$PWD/pqc-report:/out" pqc-scan run /src --out /out

ARG BASE_IMAGE
ARG CBOMKIT_ACTION_IMAGE
ARG CBOMKIT_THEIA_IMAGE

FROM ${CBOMKIT_ACTION_IMAGE} AS cbomkit
FROM ${CBOMKIT_THEIA_IMAGE} AS theia

# Download Bearer and the rulesets, verifying each against tools.lock.json.
FROM ${BASE_IMAGE} AS fetch
ARG TARGETARCH
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git python3 \
    && rm -rf /var/lib/apt/lists/*
COPY scripts/fetch_tools.py /fetch/fetch_tools.py
COPY pqcscan/data/tools.lock.json /fetch/tools.lock.json
RUN python3 /fetch/fetch_tools.py --lock /fetch/tools.lock.json --dest /fetch/out --platform "linux_${TARGETARCH}"

FROM ${BASE_IMAGE}
# The Ubuntu mirrors are briefly inconsistent while they sync, which fails `apt-get update`; retry for a while.
RUN for attempt in 1 2 3 4 5 6; do \
        apt-get update && apt-get install -y --no-install-recommends python3 python3-venv && ok=1 && break; \
        echo "apt failed (attempt $attempt), retrying in 20s"; rm -rf /var/lib/apt/lists/*; sleep 20; \
    done; [ "${ok:-}" = 1 ] \
    && rm -rf /var/lib/apt/lists/*

COPY --from=cbomkit /cbomkit-action /opt/cbomkit-action
COPY --from=theia /app/cbomkit-theia /usr/local/bin/cbomkit-theia
COPY --from=fetch /fetch/out/bin/ /usr/local/bin/
COPY --from=fetch /fetch/out/pqc-rules /opt/pqc-rules
COPY --from=fetch /fetch/out/bearer-weak-rules /opt/bearer-weak-rules

# Python dependencies are installed from hashes. The engine itself is plain Python and is copied in, not built.
COPY requirements.txt /opt/pqcscan/requirements.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/pip install --no-cache-dir --require-hashes -r /opt/pqcscan/requirements.txt
COPY pqcscan /opt/pqcscan/pqcscan
RUN printf '#!/bin/sh\nexec /opt/venv/bin/python -m pqcscan.cli "$@"\n' > /usr/local/bin/pqc-scan \
    && chmod 755 /usr/local/bin/pqc-scan

# Bearer runs `git rev-parse --show-toplevel` and carries on when it fails. Real git must never run inside a
# hostile source tree (a repository can be laid out so that git executes commands from its config), so the image
# has no git: this stub answers "not a repository".
RUN printf '#!/bin/sh\necho "fatal: not a git repository" >&2\nexit 128\n' > /usr/local/bin/git \
    && chmod 755 /usr/local/bin/git

ENV PYTHONPATH=/opt/pqcscan \
    PQCSCAN_PQC_RULES_DIR=/opt/pqc-rules/rules \
    PQCSCAN_WEAK_RULES_DIR=/opt/bearer-weak-rules \
    PQCSCAN_CBOMKIT_JAR=/opt/cbomkit-action/CBOMkit-action.jar \
    PQCSCAN_CBOMKIT_JAVA_JAR_DIR=/opt/cbomkit-action/java/scan \
    PQCSCAN_SCANNER_HOME=/tmp \
    PYTHONDONTWRITEBYTECODE=1 \
    BEARER_DISABLE_VERSION_CHECK=true

# Any unprivileged uid works (docker run --user); nothing in the image needs to be written at run time.
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin scanner
USER 10001
WORKDIR /tmp
ENTRYPOINT ["pqc-scan"]
