#!/usr/bin/env bash

set -ex

mkdir -p /app/

if [ -z "$BP_INSTALL_BRANCH" ]; then
   echo "ERROR: Make sure BP_INSTALL_BRANCH is set!"
   exit 1
fi

if [ -z "$CI_JOB_TOKEN" ]; then
   echo "ERROR: Make sure CI_JOB_TOKEN is set!"
   exit 1
fi

set +x
git clone --branch "$BP_INSTALL_BRANCH" --single-branch https://gitlab-ci-token:${CI_JOB_TOKEN}@gitlab.ddbuild.io/DataDog/benchmarking-platform-tools /tmp/benchmarking-platform-tools
set -x

cp /tmp/benchmarking-platform-tools/images/templates/linux/bp-install /app/bp-install
rm -rf /tmp/benchmarking-platform-tools

chmod +x /app/bp-install

bp-install benchmark-analyzer github-tools bp-runner

bp-runner --version && benchmark_analyzer --version
