# Benchmarks

GitLab CI configuration for microbenchmarks running on the
[Benchmarking Platform](https://datadoghq.atlassian.net/wiki/spaces/APMINT/pages/2419261562/Benchmarking+Platform).

## Layout

- `.gitlab/benchmarks.yml`: root config, included by `.gitlab-ci.yml`.
  - `microbenchmarks`: runs on `master` always, and on PR branches when benchmark-relevant
    files change. Runs entirely from this repository via
    `bp-runner .gitlab/benchmarks/bp-runner.microbenchmarks.yml` on `runner:apm-k8s-tweaked-metal`.
  - `microbenchmarks-check-big-regressions`: fails on regressions above the threshold defined in
    `bp-runner.fail-on-regression.yml`.
  - `microbenchmarks-pr-comment`: posts the baseline-vs-candidate comparison comment on the PR and
    uploads results to the Benchmarking Platform API via `bp-runner.pr-comment.yml`.
  - `build-benchmark-ci-images`: manual job included from
    [`build-ci-images.template.yml`](https://github.com/DataDog/benchmarking-platform-tools/blob/main/images/templates/gitlab/build-ci-images.template.yml).
- `.gitlab/benchmarks/`: files used by the microbenchmark jobs.
  - `container/`: Dockerfile and install scripts for `MICROBENCHMARKS_CI_IMAGE` (see
    [How to rebuild the CI Docker image](#how-to-rebuild-the-ci-docker-image)).
  - `bp-runner.microbenchmarks.yml`: fetches baseline/candidate checkouts, builds `libddwaf`, runs
    benchmarks in parallel, converts results, and uploads artifacts to S3.
  - `bp-runner.fail-on-regression.yml`: regression gate config.
  - `bp-runner.pr-comment.yml`: PR comment and BP API upload config.
- `benchmarks/`: benchmark scripts (`waf_*.rb`), shared helper (`benchmarks_helper.rb`), and pinned
  ruleset (`fixtures/ruleset.json`). Also holds `execution.yml` (CPU groups consumed by
  `microbenchmarks`).
- `spec/benchmarks_spec.rb`: smoke-tests every `benchmarks/waf_*.rb` with `VALIDATE_BENCHMARK=true`
  and checks that every file is registered in `benchmarks/execution.yml`.

## How to add a new microbenchmark

1. Write the benchmark as `benchmarks/waf_<name>.rb`. Call `BenchmarksHelper.run_scenario` so it
   saves `<name>-single-results.json` and `<name>-concurrent-results.json` for `group_by_pattern`.
2. Add the filename to `BENCHMARKS_waf` (or a new group) in `benchmarks/execution.yml`. Keep
   `CPUS_PER_BENCHMARK * number of benchmarks` within the job's `CPU_AFFINITY` range so all items
   run in parallel without queuing.
3. Run `bundle exec rspec spec/benchmarks_spec.rb` locally to verify it executes cleanly and is
   registered in `benchmarks/execution.yml`.
4. Push the branch and let the `microbenchmarks` job run. On the first run, the baseline
   (`master`'s checkout) will not contain the new benchmark and will skip it.

## How to update an existing microbenchmark

Edit the script in `benchmarks/`. The baseline run executes `master`'s copy of the suite (checked
out by `how_to_fetch_release` in `bp-runner.microbenchmarks.yml`). A renamed or removed benchmark
still runs on the baseline for one run.

## Marking a benchmark as flaky

Add a regex matching the scenario name to `FLAKY_BENCHMARKS_REGEX` in the `microbenchmarks` job in
`.gitlab/benchmarks.yml`. The benchmark still runs and reports, but does not fail
`microbenchmarks-check-big-regressions`:

```yaml
FLAKY_BENCHMARKS_REGEX: "^waf_graphql_with_sql-concurrent$"
```

Open a ticket to fix or remove it.

## How to rebuild the CI Docker image

`MICROBENCHMARKS_CI_IMAGE` is built from `container/Dockerfile` on top of
`registry.ddbuild.io/images/mirror/ruby:3.4.4`. Rebuild and repin it whenever files under
`.gitlab/benchmarks/container/` change or when updating `benchmarking-platform-tools`.

1. Edit files under `.gitlab/benchmarks/container/` and push the branch.
2. Open the pipeline on `gitlab.ddbuild.io/DataDog/apm-reliability/libddwaf-rb` and play the manual
   `build-benchmark-ci-images` job.
3. Copy the pushed image tag (`libddwaf-rb-<PIPELINE_ID>`) from the job logs.
4. Repin `MICROBENCHMARKS_CI_IMAGE` in `.gitlab/benchmarks.yml` to that tag and push:

   ```yaml
   MICROBENCHMARKS_CI_IMAGE: registry.ddbuild.io/ci/benchmarking-platform:libddwaf-rb-<NEW_PIPELINE_ID>
   ```

## How to run the suite locally

Run a single benchmark directly without the Benchmarking Platform wrapper:

```bash
bundle install
bundle exec rake libddwaf:binary
bundle exec ruby -Ilib benchmarks/waf_regular_http.rb
```

To smoke-test all benchmarks quickly (used in GitHub Actions):

```bash
bundle exec rspec spec/benchmarks_spec.rb
```

To reproduce a full CI run inside `MICROBENCHMARKS_CI_IMAGE`:

```bash
export ARTIFACTS_DIR="$(pwd)/artifacts"
mkdir -p "$ARTIFACTS_DIR"
BENCHMARKS="waf_regular_http.rb" CPU_AFFINITY="0-3" CPUS_PER_BENCHMARK="2" REPETITIONS="4" \
  bp-runner .gitlab/benchmarks/bp-runner.microbenchmarks.yml --debug
```
