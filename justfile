default:
    @just --list

host := "qreta-dev"
sock := "unix:///run/kri/kri.sock"

# Build the Linux binary through GitHub Actions and download it.
build:
    #!/usr/bin/env bash
    set -euo pipefail
    branch=$(git branch --show-current)
    echo "pushing $branch..."
    git push -u origin "$branch"
    # Select the run by the pushed head SHA: listing right after the
    # push can still return the previous run (race).
    sha=$(git rev-parse HEAD)
    for _ in 1 2 3 4 5 6; do
        run=$(gh run list --workflow=build.yml --branch="$branch" --limit=10 \
            --json databaseId,headSha -q ".[] | select(.headSha==\"$sha\") | .databaseId" | head -1)
        [ -n "$run" ] && break
        sleep 10
    done
    [ -n "$run" ] || { echo "no CI run found for $sha"; exit 1; }
    echo "waiting for run $run..."
    gh run watch "$run" --exit-status
    rm -rf target/ci && mkdir -p target/ci
    gh run download "$run" -n kri-linux-amd64 -D target/ci
    file -L target/ci/kri | grep -q "ELF 64-bit" || { echo "not a linux binary"; exit 1; }

# Ship the binary to qreta-dev and restart the unit.
deploy: build
    scp -q target/ci/kri {{host}}:/tmp/kri
    ssh {{host}} 'sudo install -m755 /tmp/kri /usr/local/bin/kri && rm /tmp/kri && sudo systemctl restart kri.service && sleep 2 && systemctl is-active kri.service && sudo test -S /run/kri/kri.sock && echo SOCKET_READY'

# Stop the CRI-O runtime so kri is the only runtime answering the socket.
crio-stop:
    ssh {{host}} 'sudo systemctl stop crio 2>/dev/null; systemctl is-active crio || true'

# Full critest against kri on qreta-dev (writes /tmp/kri-test/report.log).
critest focus="":
    ssh {{host}} 'cd /tmp/kri-test && sudo ./critest --config=/dev/null --runtime-endpoint {{sock}} --image-endpoint {{sock}} --websocket-exec --websocket-attach --websocket-portforward --ginkgo.v --ginkgo.timeout=25m --ginkgo.flake-attempts=1 --ginkgo.skip="portforward" {{focus}} 2>&1 | tee /tmp/kri-test/report.log | tail -5; grep -E "Test Suite (Failed|Passed)" /tmp/kri-test/report.log | tail -1'

# The pass/fail summary of the last critest report.
report:
    ssh {{host}} 'grep -E "Test Suite (Failed|Passed)" /tmp/kri-test/report.log | tail -1; grep -c "^\[It\]" /tmp/kri-test/report.log 2>/dev/null || true'

# Memory footprint: kri, CRI-O and containerd RSS side by side.
rss:
    ssh {{host}} 'for p in kri crio conmon containerd; do for pid in $(pgrep -x $p); do grep VmRSS /proc/$pid/status 2>/dev/null | sed "s/^/$p($pid) /"; done; done; ps -eo comm | grep -c crun'
