FROM registry.ddbuild.io/images/mirror/ruby:3.3-bookworm

ARG CI_JOB_TOKEN
ARG BP_INSTALL_BRANCH
ENV BP_INSTALL_BRANCH=${BP_INSTALL_BRANCH:-"main"}
ENV CI_JOB_TOKEN=${CI_JOB_TOKEN}
ENV BUNDLE_SILENCE_ROOT_WARNING=1

ENV PYENV_ROOT="/pyenv"
ENV PATH="$PYENV_ROOT/shims:$PYENV_ROOT/bin:/app:/app/bp-runner/:/app/benchmark-github-tools/:/app/benchmark-analyzer/:/usr/local/bundle/bin:$PATH"

WORKDIR /app

COPY install-base-deps.sh install-benchmarking-platform-tools.sh ./
RUN ./install-base-deps.sh && ./install-benchmarking-platform-tools.sh

ENV CI_JOB_TOKEN=""

WORKDIR /data
